package tool

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/termsafe"
)

// DNS lookup (A-1538, A-1574). One question, over udp, tcp, tls or https, printed in zone-file form.
// What comes back is from the network, so every line goes through termsafe, and the number and the
// length of lines are bounded, with the cut said in the output.

const (
	lookupDefaultBuf = 1232
	maxLookupLines   = 500
	maxLookupLine    = 2048
	maxDoHBody       = 65535
)

type lookupSpec struct {
	Name      string
	QType     uint16
	QClass    uint16
	Host      string // an address or a name; the box's resolver if empty
	Addr      netip.Addr
	Port      int
	Proto     string
	URL       string
	TLSName   string
	TLSVerify bool
	RD, DO    bool
	CD        bool
	EDNS      bool
	NSID      bool
	Buf       uint16
	Fallback  bool
	Src       netip.Addr
	Iface     string
	Mark      uint32
	Timeout   time.Duration
}

// parseType reads a record type name or TYPE<n>.
func parseType(s string) (uint16, error) {
	u := strings.ToUpper(s)
	if t, ok := dns.StringToType[u]; ok && u != "NONE" {
		return t, nil
	}
	if n, ok := strings.CutPrefix(u, "TYPE"); ok {
		v, err := strconv.ParseUint(n, 10, 16)
		if err == nil && v > 0 {
			return uint16(v), nil
		}
	}
	return 0, recon.BadArg("type", "E-TOOL-3", "%s is not a record type: use a name such as A, AAAA, MX, TXT, CAA or HTTPS, or TYPE<n>", s)
}

// buildQuery makes the question message.
func buildQuery(sp lookupSpec) *dns.Msg {
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.RecursionDesired = sp.RD
	m.CheckingDisabled = sp.CD
	m.Question = []dns.Question{{Name: sp.Name, Qtype: sp.QType, Qclass: sp.QClass}}
	if sp.EDNS || sp.DO || sp.NSID {
		m.SetEdns0(sp.Buf, sp.DO)
		if o := m.IsEdns0(); sp.NSID && o != nil {
			o.Option = append(o.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
		}
	}
	return m
}

// lookupName makes the question name: a domain name, absolute, or an address's reverse name.
func lookupName(in string) (name string, ptr bool, err error) {
	if a, perr := netip.ParseAddr(in); perr == nil {
		r, rerr := dns.ReverseAddr(a.Unmap().String())
		if rerr != nil {
			return "", false, recon.BadArg("name", "E-LOOKUP-1", "E-LOOKUP-1: %s can't be turned into a reverse name", in)
		}
		return r, true, nil
	}
	if strings.IndexFunc(in, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", false, recon.BadArg("name", "E-LOOKUP-1", "E-LOOKUP-1: %q is not a valid DNS name: it has a space or a control character", termsafe.Clean(in))
	}
	fq := dns.Fqdn(in)
	if _, ok := dns.IsDomainName(fq); !ok || len(fq) > 254 {
		return "", false, recon.BadArg("name", "E-LOOKUP-1", "E-LOOKUP-1: %q is not a valid DNS name", termsafe.Clean(in))
	}
	for _, l := range strings.Split(strings.TrimSuffix(fq, "."), ".") {
		if len(l) > 63 {
			return "", false, recon.BadArg("name", "E-LOOKUP-1", "E-LOOKUP-1: a label of the name is over 63 bytes")
		}
	}
	return fq, false, nil
}

// lookup runs the action.
func (s *Subsystem) lookup(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	name, ptr, err := lookupName(str(args, "name"))
	if err != nil {
		return nil, err
	}
	sp := lookupSpec{Name: name, QClass: dns.ClassINET, Proto: str(args, "protocol"), Port: num(args, "port", 0), URL: str(args, "url"),
		TLSName: str(args, "tls-name"), TLSVerify: !has(args, "tls-verify") || flag(args, "tls-verify"),
		RD: !has(args, "recursion-desired") || flag(args, "recursion-desired"), DO: flag(args, "dnssec"), CD: flag(args, "checking-disabled"),
		EDNS: !has(args, "edns") || flag(args, "edns"), NSID: flag(args, "nsid"), Buf: uint16(num(args, "edns-buffer-size", lookupDefaultBuf)),
		Fallback: !has(args, "tcp-fallback") || flag(args, "tcp-fallback"), Iface: str(args, "interface"), Timeout: dur(args, "timeout", 5*time.Second)}
	if sp.Proto == "" {
		sp.Proto = "udp"
	}
	switch str(args, "type") {
	case "":
		sp.QType = dns.TypeA
		if ptr {
			sp.QType = dns.TypePTR
		}
	default:
		if sp.QType, err = parseType(str(args, "type")); err != nil {
			return nil, err
		}
	}
	if c := strings.ToUpper(str(args, "class")); c == "CH" {
		sp.QClass = dns.ClassCHAOS
	}
	if !sp.EDNS && (sp.DO || sp.NSID) {
		return nil, recon.BadArg("edns", "E-TOOL-1", "dnssec and nsid are EDNS options: edns can't be off with them")
	}
	if has(args, "table") && sp.Iface != "" {
		return nil, recon.BadArg("table", "E-LOOKUP-4", "E-LOOKUP-4: interface and table together: the table decides the path")
	}
	if sp.Proto != "https" && sp.URL != "" {
		return nil, recon.BadArg("url", "E-TOOL-2", "url is for protocol https")
	}
	if sp.Port == 0 {
		sp.Port = map[string]int{"udp": 53, "tcp": 53, "tls": 853, "https": 443}[sp.Proto]
	}
	// The server.
	host := str(args, "server")
	v6 := has(args, "ipv6") && flag(args, "ipv6")
	if host == "" {
		if sp.Proto == "https" && sp.URL == "" {
			return nil, recon.BadArg("url", "E-TOOL-3", "https needs a url, or a server")
		}
		if sp.Proto == "https" {
			// A url alone is asked where it says, not at the loopback address (A-2027).
			pu, perr := url.Parse(sp.URL)
			if perr != nil || pu.Scheme != "https" || pu.Hostname() == "" {
				return nil, recon.BadArg("url", "E-TOOL-3", "url must be an https URL")
			}
			host = pu.Hostname()
		} else {
			host = "127.0.0.1"
			if v6 {
				host = "::1"
			}
		}
	}
	sp.Host = host
	if a, perr := netip.ParseAddr(host); perr == nil {
		sp.Addr = a.Unmap()
	} else if sp.Proto != "https" || sp.URL == "" || str(args, "server") != "" {
		var rerr error
		sp.Addr, rerr = target(ctx, map[string]any{"address": host, "ipv6": args["ipv6"]})
		if rerr != nil {
			var ae *recon.ArgError
			if errors.As(rerr, &ae) && ae.Arg == "address" {
				return nil, recon.BadArg("server", ae.Code, "%s", ae.Msg)
			}
			return nil, rerr
		}
	}
	if err := s.checkLookupURL(ctx, &sp, str(args, "server") != "", args); err != nil {
		return nil, err
	}
	if sp.Addr.IsValid() && sp.Addr.IsLinkLocalUnicast() && sp.Iface == "" {
		return nil, recon.BadArg("interface", "E-LOOKUP-3", "E-LOOKUP-3: a link-local server needs interface: the same address can be on every link")
	}
	if sp.Proto == "tls" || sp.Proto == "https" {
		if sp.TLSName == "" {
			if _, perr := netip.ParseAddr(host); perr != nil {
				sp.TLSName = host
			} else if sp.TLSVerify && !(sp.Proto == "https" && sp.URL != "") {
				return nil, recon.BadArg("tls-name", "E-LOOKUP-2", "E-LOOKUP-2: tls-name is needed to check the certificate of a server given by address: set it, or tls-verify=no")
			}
		}
	} else if sp.TLSName != "" || has(args, "tls-verify") {
		return nil, recon.BadArg("tls-name", "E-TOOL-2", "tls-name and tls-verify are for protocol tls or https")
	}
	if src := str(args, "src-address"); src != "" {
		fam6 := sp.Addr.Is6()
		if !sp.Addr.IsValid() {
			fam6 = v6
		}
		a, err := s.source(e, src, fam6)
		if err != nil {
			return nil, err
		}
		sp.Src = a
	}
	if tname := str(args, "table"); tname != "" {
		n, err := tableNumber(e, tname)
		if err != nil {
			return nil, err
		}
		if !sp.Addr.IsValid() {
			return nil, recon.BadArg("table", "E-TOOL-2", "table needs a server given by address or name")
		}
		mark, release, err := s.routeByTable(sp.Addr, n)
		if err != nil {
			return nil, err
		}
		defer release()
		sp.Mark = mark
	}
	res, err := doLookup(ctx, sp)
	if err != nil {
		return nil, err
	}
	res["command"] = lookupCommand(sp)
	// A caller watching the run, the CLI, prints lines as they come and nothing of the answer's fields, so the
	// answer is sent as lines too; one that waits for the answer reads the fields (F8).
	for _, l := range lookupText(res) {
		recon.Emit(ctx, map[string]any{"text": l})
	}
	return res, nil
}

// lookupText is the answer as the lines a shell would print: what was asked, the code, flags, time and server, then
// each section's records, and the notices. Everything in it is from the result, which is already bounded and clean.
func lookupText(res map[string]any) []string {
	str := func(k string) string { s, _ := res[k].(string); return s }
	var out []string
	if c := str("command"); c != "" {
		out = append(out, ";; "+c)
	}
	if n := str("notice"); n != "" {
		out = append(out, ";; "+n)
	}
	if rc := str("rcode"); rc != "" {
		head := ";; " + rc
		if f := str("flags"); f != "" {
			head += ", flags: " + f
		}
		if t := str("time"); t != "" {
			head += ", time: " + t + " ms"
		}
		if u := str("server-used"); u != "" {
			head += ", server: " + u
		}
		out = append(out, head)
	}
	for _, k := range []string{"extended-error", "nsid", "tls"} {
		if v := str(k); v != "" {
			out = append(out, ";; "+k+": "+v)
		}
	}
	if t, _ := res["truncated"].(bool); t {
		out = append(out, ";; the UDP answer was cut")
	}
	for _, sec := range []struct{ key, title string }{{"answer", "ANSWER"}, {"authority", "AUTHORITY"}, {"additional", "ADDITIONAL"}} {
		if l, _ := res[sec.key].([]string); len(l) > 0 {
			out = append(out, ";; "+sec.title+" SECTION:")
			out = append(out, l...)
		}
	}
	return out
}

func lookupCommand(sp lookupSpec) string {
	return fmt.Sprintf("%s %s %s @%s %s", sp.Name, dns.ClassToString[sp.QClass], dns.TypeToString[sp.QType], sp.Host, sp.Proto)
}

// serverAddr is host:port, with the interface as the zone of a link-local address.
func (sp lookupSpec) serverAddr() string {
	h := sp.Addr.String()
	if sp.Addr.Is6() && sp.Addr.IsLinkLocalUnicast() {
		h += "%" + sp.Iface
	}
	return net.JoinHostPort(h, strconv.Itoa(sp.Port))
}

func (sp lookupSpec) dialer() *net.Dialer {
	return &net.Dialer{Timeout: sp.Timeout, Control: dialControl(sp.Iface, sp.Mark)}
}

// exchange asks the question once on the transport, and returns the answer.
func (sp lookupSpec) exchange(ctx context.Context, m *dns.Msg, proto string) (*dns.Msg, time.Duration, string, error) {
	ctx, cancel := context.WithTimeout(ctx, sp.Timeout)
	defer cancel()
	if proto == "https" {
		return sp.exchangeDoH(ctx, m)
	}
	d := sp.dialer()
	if sp.Src.IsValid() {
		if proto == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: sp.Src.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: sp.Src.AsSlice()}
		}
	}
	c := &dns.Client{Net: proto, Dialer: d, Timeout: sp.Timeout, UDPSize: sp.Buf}
	if proto == "udp" && sp.Buf < 512 {
		c.UDPSize = 512
	}
	if proto == "tcp-tls" {
		c.TLSConfig = sp.tlsConfig()
	}
	conn, err := c.DialContext(ctx, sp.serverAddr())
	if err != nil {
		return nil, 0, "", err
	}
	defer conn.Close()
	r, rtt, err := c.ExchangeWithConnContext(ctx, m, conn)
	info := ""
	if tc, ok := conn.Conn.(*tls.Conn); ok {
		info = tlsInfo(tc.ConnectionState(), sp.TLSVerify)
	}
	return r, rtt, info, err
}

func (sp lookupSpec) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: sp.TLSName, InsecureSkipVerify: !sp.TLSVerify, MinVersion: tls.VersionTLS12, RootCAs: lookupRoots}
}

// lookupRoots is nil, so the system's trust decides. Tests set it to trust their own server.
var lookupRoots *x509.CertPool

func tlsInfo(cs tls.ConnectionState, verify bool) string {
	v := map[uint16]string{tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}[cs.Version]
	subj := ""
	if len(cs.PeerCertificates) > 0 {
		subj = termsafe.Clean(cs.PeerCertificates[0].Subject.String())
	}
	if verify {
		return fmt.Sprintf("%s, certificate %q, verified", v, subj)
	}
	return fmt.Sprintf("%s, certificate %q, not checked (tls-verify is off)", v, subj)
}

// exchangeDoH is RFC 8484: a POST of the wire message, the answer's body the wire message.
func (sp lookupSpec) exchangeDoH(ctx context.Context, m *dns.Msg) (*dns.Msg, time.Duration, string, error) {
	u := sp.URL
	if u == "" {
		u = "https://" + net.JoinHostPort(sp.Host, strconv.Itoa(sp.Port)) + "/dns-query"
	}
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, 0, "", errors.New("url must be an https URL")
	}
	if sp.TLSName == "" {
		sp.TLSName = pu.Hostname()
	}
	m.Id = 0 // RFC 8484 section 4.1
	wire, err := m.Pack()
	if err != nil {
		return nil, 0, "", err
	}
	d := sp.dialer()
	if sp.Src.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: sp.Src.AsSlice()}
	}
	tr := &http.Transport{
		TLSClientConfig: sp.tlsConfig(),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if sp.Addr.IsValid() {
				addr = sp.serverAddr()
				if pu.Port() != "" && sp.Host == pu.Hostname() {
					addr = net.JoinHostPort(sp.Addr.String(), pu.Port())
				}
			}
			return d.DialContext(ctx, network, addr)
		},
		DisableKeepAlives: true, Proxy: nil,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHBody+1))
	rtt := time.Since(t0)
	if err != nil {
		return nil, rtt, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, rtt, "", fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	if len(body) > maxDoHBody {
		return nil, rtt, "", errors.New("the answer is over 65535 bytes")
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
		return nil, rtt, "", errors.New("the server's answer is not application/dns-message")
	}
	var r dns.Msg
	if err := r.Unpack(body); err != nil {
		return nil, rtt, "", fmt.Errorf("the answer can't be read: %v", err)
	}
	info := ""
	if resp.TLS != nil {
		info = tlsInfo(*resp.TLS, sp.TLSVerify)
	}
	return &r, rtt, info, nil
}

// doLookup asks, follows a truncated UDP answer to TCP, and renders the result.
func doLookup(ctx context.Context, sp lookupSpec) (map[string]any, error) {
	m := buildQuery(sp)
	proto := map[string]string{"udp": "udp", "tcp": "tcp", "tls": "tcp-tls", "https": "https"}[sp.Proto]
	r, rtt, tinfo, err := sp.exchange(ctx, m, proto)
	truncated := false
	if err == nil && r.Truncated && proto == "udp" && sp.Fallback {
		truncated = true
		m2 := buildQuery(sp)
		r, rtt, tinfo, err = sp.exchange(ctx, m2, "tcp")
		proto = "tcp"
	}
	if err != nil {
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// Stopped by the caller: not an answer, and not a result.
			return nil, ctx.Err()
		}
		// A server that does not answer is a result of the lookup, in plain words, and not a fault of the box. Any
		// other failure (a certificate that does not verify, an answer that cannot be read) stays an error.
		why, silent := noAnswerWhy(err)
		if !silent {
			return nil, fmt.Errorf("no answer from %s: %v", sp.serverAddr(), termsafe.Clean(err.Error()))
		}
		return map[string]any{"notice": noAnswerText(sp, proto, why), "server-used": proto + " " + sp.serverAddr(), "truncated": false}, nil
	}
	if len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Name, sp.Name) || r.Question[0].Qtype != sp.QType {
		return nil, errors.New("the answer is to another question than was asked")
	}
	out := renderAnswer(r)
	out["time"] = strconv.FormatFloat(ms(rtt), 'f', 3, 64)
	if out["rcode"] == "REFUSED" {
		out["notice"] = "the server refused the question. If it is this box's own resolver, the access rules of /ip/dns/access decide who may ask"
	}
	out["truncated"] = truncated
	if r.Truncated && !truncated {
		out["truncated"] = true
	}
	used := proto + " " + sp.serverAddr()
	if proto == "https" {
		used = "https " + sp.Host
	}
	out["server-used"] = used
	if tinfo != "" {
		out["tls"] = tinfo
	}
	return out, nil
}

// noAnswerWhy says in plain words why a server gave no answer, when that is the reason: nothing listening, no
// route to it, or no reply in time.
func noAnswerWhy(err error) (string, bool) {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.Errno(10061)):
		return "nothing is listening there, so the connection was refused", true
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "no reply came within the timeout", true
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.Errno(10051)), errors.Is(err, syscall.Errno(10065)):
		return "there is no route to it", true
	}
	return "", false
}

// noAnswerText is the lookup's notice for a server that gave no answer.
func noAnswerText(sp lookupSpec, proto, why string) string {
	where := sp.serverAddr()
	if proto == "https" {
		where = sp.Host
	}
	return "No answer from " + where + ": " + why + "."
}

// renderAnswer turns a message into the status fields. Everything in it came from the network.
func renderAnswer(r *dns.Msg) map[string]any {
	out := map[string]any{"rcode": dns.RcodeToString[r.Rcode]}
	if out["rcode"] == "" {
		out["rcode"] = "RCODE" + strconv.Itoa(r.Rcode)
	}
	var fl []string
	h := r.MsgHdr
	for _, f := range []struct {
		on   bool
		name string
	}{{h.Response, "qr"}, {h.Authoritative, "aa"}, {h.Truncated, "tc"}, {h.RecursionDesired, "rd"}, {h.RecursionAvailable, "ra"}, {h.AuthenticatedData, "ad"}, {h.CheckingDisabled, "cd"}} {
		if f.on {
			fl = append(fl, f.name)
		}
	}
	out["flags"] = strings.Join(fl, " ")
	out["size"] = r.Len()
	out["answer"] = rrLines(r.Answer)
	out["authority"] = rrLines(r.Ns)
	var extra []dns.RR
	for _, rr := range r.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	out["additional"] = rrLines(extra)
	if o := r.IsEdns0(); o != nil {
		out["edns-udp-size"] = int(o.UDPSize())
		for _, opt := range o.Option {
			switch v := opt.(type) {
			case *dns.EDNS0_EDE:
				name := dns.ExtendedErrorCodeToString[v.InfoCode]
				if name == "" {
					name = "code " + strconv.Itoa(int(v.InfoCode))
				}
				t := fmt.Sprintf("%d %s", v.InfoCode, name)
				if v.ExtraText != "" {
					t += ": " + clip(termsafe.Clean(v.ExtraText))
				}
				out["extended-error"] = t
			case *dns.EDNS0_NSID:
				out["nsid"] = nsidText(v.Nsid)
			}
		}
	}
	return out
}

// nsidText shows an NSID as the server sent it, hex, and as text when it is all printable.
func nsidText(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) == 0 {
		return clip(termsafe.Clean(h))
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return h
		}
	}
	return fmt.Sprintf("%s (%s)", h, b)
}

func clip(s string) string {
	if len(s) > maxLookupLine {
		return s[:maxLookupLine] + fmt.Sprintf(" ... (%d more bytes)", len(s)-maxLookupLine)
	}
	return s
}

// rrLines prints records one a line, bounded, with the cut said.
func rrLines(rrs []dns.RR) []string {
	var out []string
	for i, rr := range rrs {
		if i >= maxLookupLines {
			out = append(out, fmt.Sprintf("; %d more records not shown", len(rrs)-i))
			break
		}
		out = append(out, clip(termsafe.Clean(strings.ReplaceAll(rr.String(), "\t", " "))))
	}
	return out
}
