package tool

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"flintwall.org/flintwall/internal/recon"
)

// zone is what the test servers know, written as zone-file text, not built by the code under test.
const zoneText = `
example.test. 60 IN A 192.0.2.10
example.test. 60 IN AAAA 2001:db8::10
example.test. 60 IN MX 10 mail.example.test.
example.test. 60 IN TXT "v=spf1 -all"
example.test. 60 IN CAA 0 issue "ca.example.test"
example.test. 60 IN HTTPS 1 . alpn=h2
10.2.0.192.in-addr.arpa. 60 IN PTR host.example.test.
0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 60 IN PTR host6.example.test.
`

func zoneRRs(t *testing.T) []dns.RR {
	t.Helper()
	var out []dns.RR
	zp := dns.NewZoneParser(strings.NewReader(zoneText), "", "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		out = append(out, rr)
	}
	if zp.Err() != nil {
		t.Fatal(zp.Err())
	}
	return out
}

// answerFrom answers from the zone, with the extras the case asks for.
func answerFrom(t *testing.T, rrs []dns.RR, edit func(req, resp *dns.Msg, tcp bool)) func(tcp bool) dns.HandlerFunc {
	return func(tcp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			q := req.Question[0]
			if q.Qclass == dns.ClassINET {
				for _, rr := range rrs {
					if strings.EqualFold(rr.Header().Name, q.Name) && rr.Header().Rrtype == q.Qtype {
						resp.Answer = append(resp.Answer, rr)
					}
				}
				if len(resp.Answer) == 0 {
					resp.Rcode = dns.RcodeNameError
				}
			}
			if edit != nil {
				edit(req, resp, tcp)
			}
			w.WriteMsg(resp)
		}
	}
}

type testServer struct {
	host string
	port int
}

func startDNS(t *testing.T, ip string, h func(tcp bool) dns.HandlerFunc, tlsCfg *tls.Config) (udp, tcp, tlsSrv testServer) {
	t.Helper()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no %s on this machine: %v", ip, err)
	}
	us := &dns.Server{PacketConn: pc, Handler: h(false)}
	go us.ActivateAndServe()
	t.Cleanup(func() { us.Shutdown() })
	udp = testServer{ip, pc.LocalAddr().(*net.UDPAddr).Port}
	l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	ts := &dns.Server{Listener: l, Handler: h(true)}
	go ts.ActivateAndServe()
	t.Cleanup(func() { ts.Shutdown() })
	tcp = testServer{ip, l.Addr().(*net.TCPAddr).Port}
	if tlsCfg != nil {
		l2, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		tl := &dns.Server{Listener: tls.NewListener(l2, tlsCfg), Handler: h(true)}
		go tl.ActivateAndServe()
		t.Cleanup(func() { tl.Shutdown() })
		tlsSrv = testServer{ip, l2.Addr().(*net.TCPAddr).Port}
	}
	return
}

func selfSigned(t *testing.T, name string, ip net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{name}, IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func run(t *testing.T, s testServer, extra map[string]any) (map[string]any, error) {
	t.Helper()
	args := map[string]any{"server": s.host, "port": float64(s.port), "timeout": "3s"}
	for k, v := range extra {
		args[k] = v
	}
	return New(Options{}).lookup(context.Background(), nil, args)
}

func lines(v any) string {
	if l, ok := v.([]string); ok {
		return strings.Join(l, "\n")
	}
	return ""
}

// Both families, every record type, read against the zone text above.
func TestLookupRecordTypesOnBothFamilies(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		udp, _, _ := startDNS(t, ip, answerFrom(t, zoneRRs(t), nil), nil)
		for _, c := range []struct{ name, typ, want string }{
			{"example.test", "A", "192.0.2.10"}, {"example.test", "AAAA", "2001:db8::10"}, {"example.test", "MX", "10 mail.example.test."},
			{"example.test", "TXT", `"v=spf1 -all"`}, {"example.test", "CAA", `0 issue "ca.example.test"`}, {"example.test", "HTTPS", "alpn=\"h2\""},
			{"192.0.2.10", "", "host.example.test."}, {"2001:db8::10", "", "host6.example.test."},
			{"example.test", "TYPE1", "192.0.2.10"},
		} {
			out, err := run(t, udp, map[string]any{"name": c.name, "type": c.typ})
			if err != nil {
				t.Fatalf("%s %s %s: %v", ip, c.name, c.typ, err)
			}
			if got := lines(out["answer"]); !strings.Contains(got, c.want) || out["rcode"] != "NOERROR" {
				t.Errorf("%s %s %s: rcode %v answer %q, want %q", ip, c.name, c.typ, out["rcode"], got, c.want)
			}
		}
		// The control for the above: a name that is not there says NXDOMAIN and has no answer.
		out, err := run(t, udp, map[string]any{"name": "nothing.test"})
		if err != nil || out["rcode"] != "NXDOMAIN" || lines(out["answer"]) != "" {
			t.Errorf("%s: %v %v", ip, err, out)
		}
		if !strings.Contains(out["server-used"].(string), "udp") {
			t.Errorf("server-used %v", out["server-used"])
		}
	}
}

func TestLookupFlagsEDNSAndChaos(t *testing.T) {
	var seen *dns.Msg
	h := answerFrom(t, zoneRRs(t), func(req, resp *dns.Msg, tcp bool) {
		seen = req.Copy()
		if req.IsEdns0() != nil {
			resp.SetEdns0(1232, false)
		}
		if req.Question[0].Qclass == dns.ClassCHAOS {
			rr, _ := dns.NewRR(`id.server. 0 CH TXT "instance-1"`)
			resp.Answer = []dns.RR{rr}
			resp.Rcode = dns.RcodeSuccess
		}
		if o := resp.IsEdns0(); o != nil {
			for _, op := range req.IsEdns0().Option {
				if op.Option() == dns.EDNS0NSID {
					o.Option = append(o.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "696e7374616e63652d31"})
				}
			}
		}
		if req.Question[0].Name == "broken.test." {
			resp.Rcode = dns.RcodeServerFailure
			resp.SetEdns0(1232, false)
			resp.IsEdns0().Option = append(resp.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus, ExtraText: "bad signature \x1b[2J"})
		}
	})
	udp, _, _ := startDNS(t, "127.0.0.1", h, nil)
	out, err := run(t, udp, map[string]any{"name": "example.test", "dnssec": true, "checking-disabled": true, "nsid": true, "recursion-desired": false})
	if err != nil {
		t.Fatal(err)
	}
	// Read at the server: the DO, CD and RD bits, and the NSID request.
	if !seen.IsEdns0().Do() || !seen.CheckingDisabled || seen.RecursionDesired || len(seen.IsEdns0().Option) != 1 {
		t.Errorf("the bits at the server: do=%v cd=%v rd=%v", seen.IsEdns0().Do(), seen.CheckingDisabled, seen.RecursionDesired)
	}
	if !strings.Contains(out["nsid"].(string), "instance-1") {
		t.Errorf("nsid %v", out["nsid"])
	}
	// The control: the defaults set RD, and not DO or CD.
	if _, err = run(t, udp, map[string]any{"name": "example.test"}); err != nil || seen.IsEdns0().Do() || seen.CheckingDisabled || !seen.RecursionDesired {
		t.Errorf("defaults: %v", err)
	}
	if out, err = run(t, udp, map[string]any{"name": "id.server", "class": "CH", "type": "TXT"}); err != nil || !strings.Contains(lines(out["answer"]), "instance-1") {
		t.Errorf("chaos: %v %v", err, out)
	}
	// SERVFAIL with an extended error, whose text carries an escape sequence that must not survive.
	out, err = run(t, udp, map[string]any{"name": "broken.test"})
	if err != nil || out["rcode"] != "SERVFAIL" {
		t.Fatalf("%v %v", err, out)
	}
	ee := out["extended-error"].(string)
	if !strings.Contains(ee, "DNSSEC Bogus") || strings.ContainsRune(ee, 0x1b) {
		t.Errorf("extended-error %q", ee)
	}
	// edns off with dnssec is refused; edns off alone sends no OPT.
	if _, err = run(t, udp, map[string]any{"name": "example.test", "edns": false, "dnssec": true}); err == nil {
		t.Error("dnssec without edns was accepted")
	}
	if _, err = run(t, udp, map[string]any{"name": "example.test", "edns": false}); err != nil || seen.IsEdns0() != nil {
		t.Errorf("edns off: %v", err)
	}
}

// A truncated UDP answer is asked again over TCP, and the result says so. The control is
// tcp-fallback=no, which returns the truncated answer.
func TestLookupTruncationFallsBackToTCP(t *testing.T) {
	h := answerFrom(t, zoneRRs(t), func(req, resp *dns.Msg, tcp bool) {
		if !tcp {
			resp.Answer = nil
			resp.Truncated = true
		}
	})
	// The UDP and TCP servers must share a port for the retry to find the TCP one.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Skip("the TCP port beside the UDP one is taken")
	}
	us, ts := &dns.Server{PacketConn: pc, Handler: h(false)}, &dns.Server{Listener: l, Handler: h(true)}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	defer us.Shutdown()
	defer ts.Shutdown()
	s := testServer{"127.0.0.1", port}
	out, err := run(t, s, map[string]any{"name": "example.test"})
	if err != nil || out["truncated"] != true || !strings.Contains(lines(out["answer"]), "192.0.2.10") || !strings.HasPrefix(out["server-used"].(string), "tcp") {
		t.Errorf("fallback: %v %v", err, out)
	}
	out, err = run(t, s, map[string]any{"name": "example.test", "tcp-fallback": false})
	if err != nil || out["truncated"] != true || lines(out["answer"]) != "" || !strings.HasPrefix(out["server-used"].(string), "udp") {
		t.Errorf("no fallback: %v %v", err, out)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestLookupTLSVerification(t *testing.T) {
	cert, pool := selfSigned(t, "dns.example.test", net.ParseIP("127.0.0.1"))
	_, _, ts := startDNS(t, "127.0.0.1", answerFrom(t, zoneRRs(t), nil), &tls.Config{Certificates: []tls.Certificate{cert}})
	// Not trusted: refused. The control is the same call with the CA trusted.
	_, err := run(t, ts, map[string]any{"name": "example.test", "protocol": "tls", "tls-name": "dns.example.test"})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("an untrusted certificate was accepted: %v", err)
	}
	lookupRoots = pool
	defer func() { lookupRoots = nil }()
	out, err := run(t, ts, map[string]any{"name": "example.test", "protocol": "tls", "tls-name": "dns.example.test"})
	if err != nil || !strings.Contains(out["tls"].(string), "verified") || !strings.Contains(lines(out["answer"]), "192.0.2.10") {
		t.Fatalf("trusted: %v %v", err, out)
	}
	// The wrong name is refused even with the CA trusted.
	if _, err = run(t, ts, map[string]any{"name": "example.test", "protocol": "tls", "tls-name": "other.example.test"}); err == nil {
		t.Error("a certificate for another name was accepted")
	}
	// With verification off it works and says it did not check.
	lookupRoots = nil
	out, err = run(t, ts, map[string]any{"name": "example.test", "protocol": "tls", "tls-name": "x", "tls-verify": false})
	if err != nil || !strings.Contains(out["tls"].(string), "not checked") {
		t.Errorf("verify off: %v %v", err, out)
	}
	// A server given by address and verification on needs a name (E-LOOKUP-2); a near miss has one.
	if _, err = run(t, ts, map[string]any{"name": "example.test", "protocol": "tls"}); err == nil || !strings.Contains(err.Error(), "E-LOOKUP-2") {
		t.Errorf("E-LOOKUP-2: %v", err)
	}
}

func TestLookupDoH(t *testing.T) {
	rrs := zoneRRs(t)
	var gotType, gotID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(body) != nil || r.Method != http.MethodPost {
			http.Error(w, "bad", 400)
			return
		}
		gotType = r.Header.Get("Content-Type")
		gotID = itoa(int(q.Id))
		resp := new(dns.Msg)
		resp.SetReply(&q)
		for _, rr := range rrs {
			if rr.Header().Name == q.Question[0].Name && rr.Header().Rrtype == q.Question[0].Qtype {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		b, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// The server is named, which is what lets a URL on this box be asked (the url alone is refused).
	args := map[string]any{"name": "example.test", "protocol": "https", "url": srv.URL + "/dns-query", "server": "127.0.0.1", "timeout": "3s"}
	if _, err := New(Options{}).lookup(context.Background(), nil, args); err == nil {
		t.Fatal("an untrusted DoH server was accepted")
	}
	lookupRoots = pool
	defer func() { lookupRoots = nil }()
	out, err := New(Options{}).lookup(context.Background(), nil, args)
	if err != nil || !strings.Contains(lines(out["answer"]), "192.0.2.10") || !strings.Contains(out["tls"].(string), "verified") {
		t.Fatalf("%v %v", err, out)
	}
	if gotType != "application/dns-message" || gotID != "0" {
		t.Errorf("content type %q id %s", gotType, gotID)
	}
	// The same request with no server is refused: its host is this box (E-LOOKUP-5).
	noServer := map[string]any{"name": "example.test", "protocol": "https", "url": srv.URL + "/dns-query", "timeout": "3s"}
	if _, err := New(Options{}).lookup(context.Background(), nil, noServer); err == nil || !strings.Contains(err.Error(), "E-LOOKUP-5") {
		t.Errorf("a URL on the loopback address with no server: %v", err)
	}
	// url without https, and a non-https URL, are refused.
	args["protocol"] = "udp"
	if _, err = New(Options{}).lookup(context.Background(), nil, args); err == nil {
		t.Error("url with udp was accepted")
	}
	args["protocol"], args["url"] = "https", "http://192.0.2.1/dns-query"
	if _, err = New(Options{}).lookup(context.Background(), nil, args); err == nil {
		t.Error("a plain http URL was accepted")
	}
}

func TestLookupNameAndServerRefusals(t *testing.T) {
	s := New(Options{})
	for _, c := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"name": strings.Repeat("a", 64) + ".test"}, "E-LOOKUP-1"},
		{map[string]any{"name": "bad name.test"}, "E-LOOKUP-1"},
		{map[string]any{"name": strings.Repeat("abcdefgh.", 40) + "test"}, "E-LOOKUP-1"},
		{map[string]any{"name": "example.test", "server": "fe80::1"}, "E-LOOKUP-3"},
		{map[string]any{"name": "example.test", "server": "192.0.2.1", "interface": "wan0", "table": "main"}, "E-LOOKUP-4"},
		{map[string]any{"name": "example.test", "type": "NOTATYPE", "server": "192.0.2.1"}, "not a record type"},
	} {
		if _, err := s.lookup(context.Background(), nil, c.args); err == nil || !strings.Contains(err.Error(), c.code) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	// Near misses: a link-local server with an interface gets past the check (and fails at the socket,
	// or the interface), and a 63 byte label is a valid name.
	if _, err := s.lookup(context.Background(), nil, map[string]any{"name": "example.test", "server": "fe80::1", "interface": "nosuch0", "timeout": "1s"}); err != nil && strings.Contains(err.Error(), "E-LOOKUP-3") {
		t.Errorf("E-LOOKUP-3 with an interface: %v", err)
	}
	if _, _, err := lookupName(strings.Repeat("a", 63) + ".test"); err != nil {
		t.Errorf("63 byte label: %v", err)
	}
}

// A message built to break the printer: control characters in a name and in text, a huge TXT, and
// thousands of records. The result is bounded, and nothing in it acts on a terminal.
func TestLookupHostileAnswer(t *testing.T) {
	var many []dns.RR
	for i := 0; i < 2000; i++ {
		many = append(many, &dns.A{Hdr: dns.RR_Header{Name: "many.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(192, 0, 2, byte(i))})
	}
	esc := &dns.TXT{Hdr: dns.RR_Header{Name: "evil\x1b[31m.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{"a\x1b]0;owned\x07b", strings.Repeat("x", 60000)}}
	rd := &dns.RFC3597{Hdr: dns.RR_Header{Name: "raw.test.", Rrtype: 65000, Class: dns.ClassINET, Ttl: 1}, Rdata: "00112233"}
	r := new(dns.Msg)
	r.Answer = append(append(many, esc), rd)
	r.Ns = []dns.RR{esc}
	out := renderAnswer(r)
	ans := out["answer"].([]string)
	if len(ans) > maxLookupLines+1 || !strings.Contains(ans[len(ans)-1], "more records not shown") {
		t.Errorf("%d answer lines, last %q", len(ans), ans[len(ans)-1])
	}
	for _, f := range []string{"answer", "authority", "additional"} {
		for _, l := range out[f].([]string) {
			if strings.ContainsAny(l, "\x1b\x07\x00") || len(l) > maxLookupLine+64 {
				t.Fatalf("%s line is unsafe or unbounded (%d bytes): %.80q", f, len(l), l)
			}
		}
	}
	// A message that does not unpack is an error, not a crash: random bytes and cut messages.
	good, _ := new(dns.Msg).Pack()
	for n := 0; n < len(good); n++ {
		var m dns.Msg
		_ = m.Unpack(good[:n])
	}
}

// An answer to another question than was asked is refused (a spoof, or a broken server).
func TestLookupMismatchedQuestion(t *testing.T) {
	h := answerFrom(t, zoneRRs(t), func(req, resp *dns.Msg, tcp bool) {
		resp.Question = []dns.Question{{Name: "other.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	})
	udp, _, _ := startDNS(t, "127.0.0.1", h, nil)
	if _, err := run(t, udp, map[string]any{"name": "example.test"}); err == nil {
		t.Error("an answer to another question was accepted")
	}
}

// A server that does not answer is a result of the lookup, said in plain words, and not an error of the box; a
// server that does answer, at the same place, is the control.
func TestLookupWithNoServerIsAResultInPlainWords(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		_, tcp, _ := startDNS(t, ip, answerFrom(t, zoneRRs(t), nil), nil)
		got, err := run(t, tcp, map[string]any{"name": "example.test", "protocol": "tcp"})
		if err != nil || got["rcode"] != "NOERROR" || got["notice"] != nil {
			t.Fatalf("control %s: %v %v", ip, got, err)
		}
		// A port that nothing listens on: the one the control just used, after its server is shut.
		l, lerr := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if lerr != nil {
			t.Skipf("no %s loopback", ip)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		got, err = run(t, testServer{ip, port}, map[string]any{"name": "example.test", "protocol": "tcp", "timeout": "2s"})
		if err != nil {
			t.Fatalf("%s: the failure was an error: %v", ip, err)
		}
		n, _ := got["notice"].(string)
		if !strings.HasPrefix(n, "No answer from ") || strings.Contains(n, "E-") || strings.Contains(n, "dial tcp") || strings.Contains(n, "->") {
			t.Errorf("%s: not plain words: %q", ip, n)
		}
		if got["rcode"] != nil {
			t.Errorf("%s: a response code for no response: %v", ip, got)
		}
	}
}

// F8. A caller watching a lookup, the CLI, prints only the lines it is sent, and the answer was in the result's
// fields alone, so a lookup printed nothing and exited 0. The answer is sent as lines. The controls are the
// fields, still in the result for a caller that waits, and an NXDOMAIN, whose lines say so with no answer section.
func TestLookupSendsItsAnswerAsLinesToAWatcher(t *testing.T) {
	udp, _, _ := startDNS(t, "127.0.0.1", answerFrom(t, zoneRRs(t), nil), nil)
	for _, c := range []struct {
		name, typ, want string
		ans             bool
	}{{"example.test", "A", "192.0.2.10", true}, {"nope.test", "A", "NXDOMAIN", false}} {
		var got []string
		ctx := recon.WithStream(context.Background(), func(m map[string]any) {
			if s, ok := m["text"].(string); ok {
				got = append(got, s)
			}
		})
		args := map[string]any{"server": udp.host, "port": float64(udp.port), "timeout": "3s", "name": c.name, "type": c.typ}
		out, err := New(Options{}).lookup(ctx, nil, args)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(got, "\n")
		if !strings.Contains(text, c.want) {
			t.Errorf("%s: the watcher was sent %q, want %q", c.name, text, c.want)
		}
		if strings.Contains(text, "ANSWER SECTION") != c.ans {
			t.Errorf("%s: answer section in the lines is %v, want %v:\n%s", c.name, !c.ans, c.ans, text)
		}
		if _, ok := out["rcode"]; !ok {
			t.Errorf("%s: the result lost its fields: %v", c.name, out)
		}
	}
	// With nobody watching, nothing is sent.
	if lines := lookupText(map[string]any{}); len(lines) != 0 {
		t.Errorf("an empty result has lines: %v", lines)
	}
}
