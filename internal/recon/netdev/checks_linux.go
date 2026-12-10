//go:build linux

package netdev

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// control binds a probe's socket to its path: the interface, and the mark that takes it to a
// private table, so it never depends on the route the check controls.
func control(s CheckSpec) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var serr error
		v6 := strings.Contains(network, "6") // tcp6, udp6, ip6, or ip6:ipv6-icmp
		err := c.Control(func(fd uintptr) {
			setOpt := func(level, opt, v int) {
				if serr == nil {
					serr = unix.SetsockoptInt(int(fd), level, opt, v)
				}
			}
			if s.SourceIface != "" {
				if serr = unix.BindToDevice(int(fd), s.SourceIface); serr != nil {
					return
				}
			}
			mark := s.Mark
			if mark == 0 {
				mark = s.FwMark
			}
			if mark != 0 {
				setOpt(unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
			// The class and the hop limit, on the family the socket is.
			if v6 {
				setOpt(unix.IPPROTO_IPV6, unix.IPV6_TCLASS, s.DSCP<<2)
				if s.TTL > 0 {
					setOpt(unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, s.TTL)
				}
			} else {
				setOpt(unix.IPPROTO_IP, unix.IP_TOS, s.DSCP<<2)
				if s.TTL > 0 {
					setOpt(unix.IPPROTO_IP, unix.IP_TTL, s.TTL)
				}
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

func errWord(err error) string {
	switch {
	case errors.Is(err, unix.ENODEV), errors.Is(err, unix.ENXIO):
		return "interface-missing"
	case errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.EHOSTUNREACH):
		return "no-route"
	case errors.Is(err, unix.EPERM):
		// What the output hook's drop gives the sender: the firewall, not the routes.
		return "blocked-by-firewall"
	case errors.Is(err, unix.EINVAL):
		return "invalid-argument: " + err.Error()
	case errors.Is(err, unix.ECONNREFUSED):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, unix.ETIMEDOUT), errors.Is(err, unix.EAGAIN), isTimeout(err):
		return "timeout"
	}
	return err.Error()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// runProbe does one probe.
func runProbe(ctx context.Context, s CheckSpec) ProbeResult {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	start := time.Now()
	var res ProbeResult
	var err error
	// A check that follows the router the default goes by (A-3729) has no path until a router is heard:
	// it fails here, whatever its type, and never reaches a lookup of the word as a host name.
	if s.Target == routing.CheckCurrentRouter || s.Gateway == routing.CheckCurrentRouter {
		return ProbeResult{Err: "waiting-for-router: no router advertising a default has been heard on " + orWord(s.SourceIface, "its interface"), At: start}
	}
	switch s.Type {
	case "tcp":
		err = probeTCP(ctx, s)
	case "dns":
		err = probeDNS(ctx, s)
	case "http":
		res.HTTPStatus, err = probeHTTP(ctx, s)
	default:
		err = probeICMP(ctx, s)
	}
	res.Latency = time.Since(start)
	if err != nil {
		res.Err = errWord(err)
		return res
	}
	res.OK = true
	return res
}

func zoneOf(s CheckSpec, a netip.Addr) string {
	if isV6LinkLocal(a) {
		return s.SourceIface
	}
	return ""
}

// probeICMP sends one echo and waits for its own reply. A reply that isn't an echo reply with this
// id and sequence from this address doesn't count, so an error from a router on the way can't be
// taken for a healthy path.
func probeICMP(ctx context.Context, s CheckSpec) error {
	target, err := netip.ParseAddr(s.Target)
	if err != nil {
		return err
	}
	network, reqType, repType := "ip4:icmp", byte(8), byte(0)
	if target.Is6() {
		network, reqType, repType = "ip6:ipv6-icmp", 128, 129
	}
	lc := net.ListenConfig{Control: control(s)}
	listen := ""
	if s.SourceAddr != "" {
		listen = s.SourceAddr
	}
	pc, err := lc.ListenPacket(ctx, network, listen)
	if err != nil {
		return err
	}
	defer pc.Close()
	id, seq := uint16(rand.Uint32()), uint16(rand.Uint32())
	size := s.PacketSize
	if size <= 0 {
		size = 16 // a spec from before packet-size, as a test makes
	}
	msg := make([]byte, 8+size)
	msg[0] = reqType
	binary.BigEndian.PutUint16(msg[4:], id)
	binary.BigEndian.PutUint16(msg[6:], seq)
	if target.Is4() {
		binary.BigEndian.PutUint16(msg[2:], icmpSum(msg))
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = pc.SetDeadline(dl)
	}
	dst := &net.IPAddr{IP: net.IP(target.AsSlice()), Zone: zoneOf(s, target)}
	if _, err := pc.WriteTo(msg, dst); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		ipa, ok := from.(*net.IPAddr)
		if !ok || !ipa.IP.Equal(net.IP(target.AsSlice())) || n < 8 || buf[0] != repType {
			continue
		}
		if binary.BigEndian.Uint16(buf[4:]) == id && binary.BigEndian.Uint16(buf[6:]) == seq {
			return nil
		}
	}
}

func icmpSum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func (s CheckSpec) dialer() (*net.Dialer, error) {
	d := &net.Dialer{Control: control(s)}
	if s.SourceAddr != "" {
		a, err := netip.ParseAddr(s.SourceAddr)
		if err != nil {
			return nil, err
		}
		d.LocalAddr = &net.TCPAddr{IP: net.IP(a.AsSlice())}
	}
	return d, nil
}

func probeTCP(ctx context.Context, s CheckSpec) error {
	d, err := s.dialer()
	if err != nil {
		return err
	}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.Target, strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if s.TCPSend != "" {
		if _, err := c.Write([]byte(s.TCPSend)); err != nil {
			return err
		}
	}
	if s.TCPExpect == "" {
		return nil
	}
	// What comes back, until it holds what's expected, the far end closes, or time's up.
	var got []byte
	buf := make([]byte, 4096)
	for len(got) < 64<<10 {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if strings.Contains(string(got), s.TCPExpect) {
			return nil
		}
		if err != nil {
			if isTimeout(err) {
				return err
			}
			break
		}
	}
	return errors.New("wrong-reply: the reply didn't hold tcp-expect")
}

// dnsAnswers reads the addresses in a DNS reply's answer section, skipping its questions.
func dnsAnswers(b []byte) []netip.Addr {
	if len(b) < 12 {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
	at := 12
	skipName := func() bool {
		for at < len(b) {
			l := int(b[at])
			switch {
			case l == 0:
				at++
				return true
			case l&0xc0 == 0xc0:
				at += 2
				return true
			}
			at += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skipName() {
			return nil
		}
		at += 4
	}
	var out []netip.Addr
	for i := 0; i < an && at < len(b); i++ {
		if !skipName() || at+10 > len(b) {
			break
		}
		typ, rdlen := binary.BigEndian.Uint16(b[at:]), int(binary.BigEndian.Uint16(b[at+8:]))
		at += 10
		if at+rdlen > len(b) {
			break
		}
		if (typ == 1 && rdlen == 4) || (typ == 28 && rdlen == 16) {
			if a, ok := netip.AddrFromSlice(b[at : at+rdlen]); ok {
				out = append(out, a)
			}
		}
		at += rdlen
	}
	return out
}

var dnsTypes = map[string]uint16{"A": 1, "NS": 2, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}

// probeDNS asks target directly, not the local resolver. An answer of any kind with no error code
// is a success: it's the server being checked, not the record.
func probeDNS(ctx context.Context, s CheckSpec) error {
	d, err := s.dialer()
	if err != nil {
		return err
	}
	if s.SourceAddr != "" {
		a, _ := netip.ParseAddr(s.SourceAddr)
		d.LocalAddr = &net.UDPAddr{IP: net.IP(a.AsSlice())}
	}
	c, err := d.DialContext(ctx, "udp", net.JoinHostPort(s.Target, strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	id := uint16(rand.Uint32())
	q := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(s.DNSName, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("bad dns-name")
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, dnsTypes[s.DNSType])
	q = binary.BigEndian.AppendUint16(q, 1)
	if _, err := c.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		if n < 12 || binary.BigEndian.Uint16(buf) != id || buf[2]&0x80 == 0 {
			continue
		}
		if rc := buf[3] & 0x0f; rc != 0 {
			return fmt.Errorf("wrong-status: dns rcode %d", rc)
		}
		if s.DNSExpect == "" {
			return nil
		}
		want, _ := netip.ParseAddr(s.DNSExpect)
		for _, a := range dnsAnswers(buf[:n]) {
			if a == want {
				return nil
			}
		}
		return errors.New("wrong-answer: no " + s.DNSExpect + " in the reply")
	}
}

func statusAllowed(spec string, status int) bool {
	for _, part := range strings.Split(spec, ",") {
		a, b, ranged := strings.Cut(part, "-")
		lo, _ := strconv.Atoi(a)
		hi := lo
		if ranged {
			hi, _ = strconv.Atoi(b)
		}
		if status >= lo && status <= hi {
			return true
		}
	}
	return false
}

func probeHTTP(ctx context.Context, s CheckSpec) (int, error) {
	d, err := s.dialer()
	if err != nil {
		return 0, err
	}
	tr := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: !s.HTTPVerify, ServerName: s.HTTPHost}}
	defer tr.CloseIdleConnections()
	scheme := "http"
	if s.HTTPTLS {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(s.Target, strconv.Itoa(s.Port))+s.HTTPPath, nil)
	if err != nil {
		return 0, err
	}
	if s.HTTPHost != "" {
		req.Host = s.HTTPHost
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if !statusAllowed(s.HTTPStatus, resp.StatusCode) {
		return resp.StatusCode, fmt.Errorf("wrong-status: %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// StatusPaths implements recon.StatusSource.
func (s *Checks) StatusPaths() []string { return []string{routing.Check.Path} }

// Status implements recon.StatusSource.
func (s *Checks) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	out := s.k.checks.statusOf(row.ID)
	e := row.Effective()
	// Whether each route row's kernel route is there now: its key from the last pass's wanted
	// routes, and the kernel's routes as the last pass read them, or read now.
	d := s.k.lastRoutes.Load()
	// The routes come from the read every status shares, kept until a route event says they changed,
	// so a trigger reading this every second doesn't make the kernel dump its table every second.
	var routes map[string]KernelRoute
	list, err := s.k.statusRoutesNow()
	if err == nil {
		routes = indexRoutes(list)
	}
	inKernel := func(rowID string) (bool, bool) {
		if d == nil || err != nil {
			return false, false
		}
		for i := range d.Routes {
			if slices.Contains(d.Routes[i].Rows, rowID) {
				_, there := routes[d.Routes[i].Key]
				return there, true
			}
		}
		return false, false
	}
	out["drives"] = drivesOf(e, row.ID, s.k.CheckVerdicts(e)[row.ID], inKernel)
	if p, _ := out["probe-path"].(string); p != "" {
		out["probe-path"] = p + replyNote(e, row)
	}
	return out, nil
}

// replyNote says which source addresses a check's replies are let back to by its reply rule, for a check
// with a private path, or that none is known, so there is no such rule (A-5174).
func replyNote(e *schema.Effective, row schema.EffRow) string {
	if row.Get("gateway").IsZero() && row.Get("routing-table").Str() == "main" {
		return ""
	}
	addrs := routing.CheckTargetAddrs(row.Get("target"))
	if len(addrs) == 0 {
		return ""
	}
	from := checkSources(e, row, addrs[0])
	if len(from) == 0 {
		return ", replies: no source address known, so none is let back past a reverse-path filter while the route is out"
	}
	words := make([]string, len(from))
	for i, a := range from {
		words[i] = a.String()
	}
	return ", replies to " + strings.Join(words, ", ")
}

// ActionPaths implements recon.ActionSource.
func (s *Checks) ActionPaths() []string { return []string{routing.Check.Path} }

// Action implements recon.ActionSource.
func (s *Checks) Action(ctx context.Context, _, name string, row *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	if name != "probe-now" || row == nil {
		return nil, recon.ErrNoAction
	}
	spec, ok := s.k.checks.specs()[row.ID]
	if !ok {
		return nil, recon.Refused("E-NET-4", "this check isn't running yet")
	}
	// Every target, side by side, a row each (A-5172). The first failure's error and latency are the
	// result's own, as they were with one target.
	targets := spec.targetList()
	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.k.checks.probe(ctx, spec.forTarget(t))
		}()
	}
	wg.Wait()
	out := map[string]any{"ok": true, "probe-path": spec.path()}
	rows := []map[string]any{}
	passed := 0
	for i, res := range results {
		rows = append(rows, map[string]any{"target": targets[i], "ok": res.OK, "latency": latencyText(res.Latency), "error": res.Err, "http-status": res.HTTPStatus})
		if res.OK {
			passed++
		}
		if i == 0 || (!res.OK && out["ok"] == true) {
			out["ok"], out["latency"], out["error"], out["http-status"] = res.OK, latencyText(res.Latency), res.Err, res.HTTPStatus
		}
	}
	out["ok"] = passed == len(results)
	out["passed"] = fmt.Sprintf("%d of %d targets answered", passed, len(results))
	out["targets"] = rows
	return out, nil
}

// ProbeControl is the socket setup the health checks use, for the tools that probe the same way: the
// interface, the mark, the class and the hop limit (A-308).
func ProbeControl(s CheckSpec) func(network, address string, c syscall.RawConn) error {
	return control(s)
}

// ICMPSum is the Internet checksum of an ICMPv4 message.
func ICMPSum(b []byte) uint16 { return icmpSum(b) }
