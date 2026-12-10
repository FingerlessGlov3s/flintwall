//go:build linux

// netlab-agent is the network lab's own tool (test/netlab, A-4702): one process that plays every simulated host's
// services and traffic, each socket made inside that host's network namespace, so the firewall sees separate hosts
// (their own MAC and addresses) while the farm VM runs one small program. Nothing of the product's code is in it.
//
//	netlab-agent serve  -hosts hosts.conf                       every host's responders
//	netlab-agent gen    -hosts hosts.conf -profiles profiles.conf [-scale 1.0] [-stats file]
//	netlab-agent matrix -hosts hosts.conf -matrix matrix.conf    the policy matrix, IPv4 and IPv6, with controls
//	netlab-agent status -stats file                              what gen has done so far
//
// A responder answers every connection with one line, "netlab token=<host> port=<port> peer=<address>", the
// address being the one the connection came from as the responder saw it, so a probe knows which host answered
// and whether its address was translated. An HTTP port answers a request with the same line as its body, and
// /bulk?bytes=N with N bytes. A UDP port answers each datagram with the line.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Host is one line of hosts.conf.
type Host struct {
	Name, Net, MAC string
	V4, GW4        string // V4 "dhcp": read from addrDir once the lease is bound
	V6, GW6        string
	Listen         []Listen
}

// Listen is one responder: tcp, udp or http, and a port.
type Listen struct {
	Proto string
	Port  int
}

var addrDir = "/run/netlab/addr"

func (h *Host) virtual() bool { return h.MAC == "-" }

// Addr is the host's address of a family (4 or 6), without its prefix length, or nothing.
func (h *Host) Addr(fam int) (netip.Addr, bool) {
	s := h.V6
	if fam == 4 {
		s = h.V4
		if s == "dhcp" {
			b, err := os.ReadFile(addrDir + "/" + h.Name + ".v4")
			if err != nil {
				return netip.Addr{}, false
			}
			s = strings.TrimSpace(string(b))
		}
	}
	if s == "-" || s == "" {
		return netip.Addr{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), true
	}
	a, err := netip.ParseAddr(s)
	return a, err == nil
}

func readHosts(file string) (map[string]*Host, []*Host, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	by := map[string]*Host{}
	var list []*Host
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) != 8 {
			return nil, nil, fmt.Errorf("%s:%d: want 8 fields (name net mac v4 gw4 v6 gw6 listen), got %d", file, n, len(fs))
		}
		h := &Host{Name: fs[0], Net: fs[1], MAC: fs[2], V4: fs[3], GW4: fs[4], V6: fs[5], GW6: fs[6]}
		if fs[7] != "-" {
			for _, l := range strings.Split(fs[7], ",") {
				p, port, ok := strings.Cut(l, "/")
				pn, err := strconv.Atoi(port)
				if !ok || err != nil || (p != "tcp" && p != "udp" && p != "http") {
					return nil, nil, fmt.Errorf("%s:%d: listen %q: want tcp/N, udp/N or http/N", file, n, l)
				}
				h.Listen = append(h.Listen, Listen{p, pn})
			}
		}
		if by[h.Name] != nil {
			return nil, nil, fmt.Errorf("%s:%d: host %s twice", file, n, h.Name)
		}
		by[h.Name] = h
		list = append(list, h)
	}
	return by, list, sc.Err()
}

// inNS runs f on a thread of its own inside the namespace. The thread is never unlocked, so Go ends it when the
// goroutine returns, and no other goroutine ever runs in a namespace it did not ask for. A socket keeps the
// namespace it was made in, so f's sockets can be used from anywhere afterwards.
func inNS(ns string, f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- fmt.Errorf("namespace %s: %w", ns, err)
			return
		}
		defer unix.Close(fd)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("setns %s: %w", ns, err)
			return
		}
		errc <- f()
	}()
	return <-errc
}

func token(host string, port int, peer string) string {
	return fmt.Sprintf("netlab token=%s port=%d peer=%s\n", host, port, peer)
}

func peerOf(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	return a.String()
}

// ---- serve ----

func serve(hostsFile string) error {
	_, list, err := readHosts(hostsFile)
	if err != nil {
		return err
	}
	opened := 0
	for _, h := range list {
		if h.virtual() {
			continue
		}
		for _, l := range h.Listen {
			h, l := h, l
			err := inNS(h.Name, func() error {
				switch l.Proto {
				case "udp":
					c, err := net.ListenPacket("udp", fmt.Sprintf(":%d", l.Port))
					if err != nil {
						return err
					}
					go serveUDP(h.Name, l.Port, c)
				default:
					ln, err := net.Listen("tcp", fmt.Sprintf(":%d", l.Port))
					if err != nil {
						return err
					}
					if l.Proto == "http" {
						go serveHTTP(h.Name, l.Port, ln)
					} else {
						go serveTCP(h.Name, l.Port, ln)
					}
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("%s %s/%d: %w", h.Name, l.Proto, l.Port, err)
			}
			opened++
		}
	}
	fmt.Printf("serve: %d responders open\n", opened)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	return nil
}

func serveTCP(name string, port int, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Minute))
			io.WriteString(c, token(name, port, peerOf(c.RemoteAddr())))
			// A stream: whatever the client sends is read and dropped, until it closes.
			io.Copy(io.Discard, c)
		}()
	}
}

func serveHTTP(name string, port int, ln net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		n = min(max(n, 0), 200<<20)
		w.Header().Set("Content-Length", strconv.FormatInt(n+int64(len(token(name, port, peerOf(addrOf(r))))), 10))
		io.WriteString(w, token(name, port, peerOf(addrOf(r))))
		io.CopyN(w, zeroReader{}, n)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, token(name, port, peerOf(addrOf(r))))
	})
	// A client that doesn't speak HTTP first (a stream, a TLS-like client on 443) gets the plain responder: the
	// token, then everything it sends is read and dropped.
	cl := &chanListener{c: make(chan net.Conn), addr: ln.Addr()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go func() {
				br := bufio.NewReader(c)
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				head, _ := br.Peek(4)
				c.SetReadDeadline(time.Time{})
				switch string(head) {
				case "GET ", "HEAD", "POST":
					cl.c <- &peekedConn{Conn: c, r: br}
				default:
					defer c.Close()
					c.SetDeadline(time.Now().Add(30 * time.Minute))
					io.WriteString(c, token(name, port, peerOf(c.RemoteAddr())))
					io.Copy(io.Discard, br)
				}
			}()
		}
	}()
	(&http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}).Serve(cl)
}

type chanListener struct {
	c    chan net.Conn
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) { return <-l.c, nil }
func (l *chanListener) Close() error              { return nil }
func (l *chanListener) Addr() net.Addr            { return l.addr }

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

func addrOf(r *http.Request) net.Addr { return addrString(r.RemoteAddr) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func serveUDP(name string, port int, c net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if n > 0 && buf[0] == 'Q' { // a probe or a call wants an answer; media packets ("M") are only absorbed
			c.WriteTo([]byte(token(name, port, peerOf(from))), from)
		}
	}
}

// ---- probes, shared by gen and matrix ----

// dial opens a connection from a host's namespace.
func dial(src, network string, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	var c net.Conn
	err := inNS(src, func() error {
		var err error
		c, err = net.DialTimeout(network, dst.String(), timeout)
		return err
	})
	return c, err
}

// probeTCP connects, asks as HTTP would, and returns the token line it got back.
func probeTCP(src string, dst netip.AddrPort, timeout time.Duration) (string, error) {
	c, err := dial(src, "tcp", dst, timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	io.WriteString(c, "GET / HTTP/1.0\r\nHost: netlab\r\n\r\n")
	// A plain responder sends its line at once and keeps the connection; HTTP sends it as the body. Read lines
	// until one holds the token.
	sc := bufio.NewScanner(io.LimitReader(c, 8192))
	for sc.Scan() {
		if tok, err := findToken(sc.Text() + "\n"); err == nil {
			return tok, nil
		}
	}
	return "", errors.New("no token in the answer")
}

func probeUDP(src string, dst netip.AddrPort, timeout time.Duration) (string, error) {
	c, err := dial(src, "udp", dst, timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	buf := make([]byte, 512)
	for try := 0; try < 3; try++ {
		c.SetDeadline(time.Now().Add(timeout / 3))
		c.Write([]byte("Q netlab probe"))
		if n, err := c.Read(buf); err == nil {
			return findToken(string(buf[:n]))
		}
	}
	return "", errors.New("no answer")
}

func findToken(s string) (string, error) {
	i := strings.Index(s, "netlab token=")
	if i < 0 {
		return "", errors.New("no token in the answer")
	}
	s = s[i:]
	if j := strings.IndexByte(s, '\n'); j >= 0 {
		s = s[:j]
	}
	return s, nil
}

func tokenField(tok, key string) string {
	for _, f := range strings.Fields(tok) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// ---- matrix ----

// Row is one line of matrix.conf: the source host, the destination (a host, or a host's address with the host
// expected to answer, "box-wan>dmz-web"), protocol and port, the expected result on each family (allow, deny, or
// "-" for a family the row doesn't cover), what source the answering host must see ("nat" the box's WAN address,
// "self" the source's own, "-" not checked), and for a deny row the id of its positive control.
type Row struct {
	ID, Src, Dst, Answer, Proto string
	Port                        int
	Want                        [2]string // IPv4, IPv6
	Seen                        string
	Control                     string
	Line                        int
}

func readMatrix(file string) ([]Row, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rows []Row
	ids := map[string]bool{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fs := strings.Fields(line)
		if len(fs) == 0 {
			continue
		}
		if len(fs) != 9 {
			return nil, fmt.Errorf("%s:%d: want 9 fields (id src dst proto port v4 v6 seen control), got %d", file, n, len(fs))
		}
		port, err := strconv.Atoi(fs[4])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: port %q", file, n, fs[4])
		}
		r := Row{ID: fs[0], Src: fs[1], Dst: fs[2], Proto: fs[3], Port: port, Want: [2]string{fs[5], fs[6]}, Seen: fs[7], Control: fs[8], Line: n}
		r.Dst, r.Answer, _ = strings.Cut(r.Dst, ">")
		if r.Answer == "" {
			r.Answer = r.Dst
		}
		for _, w := range r.Want {
			if w != "allow" && w != "deny" && w != "-" {
				return nil, fmt.Errorf("%s:%d: expected result %q: allow, deny or -", file, n, w)
			}
		}
		if (r.Want[0] == "deny" || r.Want[1] == "deny") && r.Control == "-" {
			return nil, fmt.Errorf("%s:%d: row %s denies with no positive control", file, n, r.ID)
		}
		if ids[r.ID] {
			return nil, fmt.Errorf("%s:%d: row id %s twice", file, n, r.ID)
		}
		ids[r.ID] = true
		rows = append(rows, r)
	}
	for _, r := range rows {
		if r.Control != "-" && !ids[r.Control] {
			return nil, fmt.Errorf("%s:%d: row %s's control %s is not a row", file, r.Line, r.ID, r.Control)
		}
	}
	return rows, sc.Err()
}

type result struct {
	got, detail string // got: allow or deny
	pass        bool
}

func matrix(hostsFile, matrixFile string) int {
	hosts, _, err := readHosts(hostsFile)
	if err != nil {
		fmt.Println("hosts:", err)
		return 2
	}
	rows, err := readMatrix(matrixFile)
	if err != nil {
		fmt.Println("matrix:", err)
		return 2
	}
	res := map[string][2]*result{}
	fams := [2]int{4, 6}
	for _, r := range rows {
		var pair [2]*result
		for i, fam := range fams {
			if r.Want[i] == "-" {
				continue
			}
			pair[i] = runRow(hosts, r, fam)
		}
		res[r.ID] = pair
	}
	fail, pass, skipped := 0, 0, 0
	fmt.Printf("%-6s %-13s %-20s %-9s %-4s %-28s %-28s\n", "row", "source", "destination", "service", "fam", "expected / got", "detail")
	for _, r := range rows {
		for i, fam := range fams {
			x := res[r.ID][i]
			if x == nil {
				continue
			}
			// A deny passes only when its control passed on the same family in this run.
			if x.pass && r.Want[i] == "deny" {
				c := res[r.Control][i]
				if c == nil || !c.pass || c.got != "allow" {
					x.pass = false
					x.detail = "control " + r.Control + " did not pass on this family: " + x.detail
				}
			}
			mark := "PASS"
			if !x.pass {
				mark = "FAIL"
				fail++
			} else {
				pass++
			}
			dst := r.Dst
			if r.Answer != r.Dst {
				dst += ">" + r.Answer
			}
			fmt.Printf("%-6s %-13s %-20s %-9s IPv%d %-28s %s %s\n", r.ID, r.Src, dst, fmt.Sprintf("%s/%d", r.Proto, r.Port), fam,
				r.Want[i]+" / "+x.got, mark, x.detail)
		}
		if res[r.ID][0] == nil && res[r.ID][1] == nil {
			skipped++
		}
	}
	fmt.Printf("matrix: %d checks passed, %d failed, %d rows with no family\n", pass, fail, skipped)
	if fail > 0 {
		return 1
	}
	return 0
}

func runRow(hosts map[string]*Host, r Row, fam int) *result {
	src, dst, ans := hosts[r.Src], hosts[r.Dst], hosts[r.Answer]
	if src == nil || dst == nil || ans == nil {
		return &result{got: "error", detail: "unknown host in the row"}
	}
	da, ok := dst.Addr(fam)
	if !ok {
		return &result{got: "error", detail: fmt.Sprintf("%s has no IPv%d address", dst.Name, fam)}
	}
	sa, _ := src.Addr(fam)
	ap := netip.AddrPortFrom(da, uint16(r.Port))
	var tok string
	var err error
	if r.Proto == "udp" {
		tok, err = probeUDP(src.Name, ap, 3*time.Second)
	} else {
		tok, err = probeTCP(src.Name, ap, 3*time.Second)
	}
	want := r.Want[map[int]int{4: 0, 6: 1}[fam]]
	if err != nil {
		x := &result{got: "deny", detail: shortErr(err)}
		x.pass = want == "deny"
		return x
	}
	who := tokenField(tok, "token")
	peer := tokenField(tok, "peer")
	x := &result{got: "allow", detail: "answered by " + who + ", saw " + peer}
	if who != ans.Name {
		// Something answered, but not the host the row names: neither an allow nor a deny of what was asked.
		x.got = "wrong-host"
		return x
	}
	x.pass = want == "allow"
	if x.pass {
		seen := r.Seen
		if seen == "nat" && fam == 6 {
			seen = "self" // IPv6 is routed, not translated: the source keeps its own address
		}
		switch seen {
		case "nat":
			wan, _ := hosts["box-wan"].Addr(fam)
			if peer != wan.String() {
				x.pass = false
				x.detail += ", expected the WAN address " + wan.String()
			}
		case "self":
			if peer != sa.String() {
				x.pass = false
				x.detail += ", expected the source's own " + sa.String()
			}
		}
	}
	return x
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "no answer"):
		return "no answer (dropped)"
	case strings.Contains(s, "connection refused"):
		return "refused"
	case strings.Contains(s, "no route to host"), strings.Contains(s, "host is unreachable"),
		strings.Contains(s, "permission denied"): // ICMPv6 administratively prohibited
		return "unreachable (rejected)"
	case strings.Contains(s, "network is unreachable"):
		return "network unreachable"
	}
	if len(s) > 60 {
		s = s[len(s)-60:]
	}
	return s
}

// ---- gen ----

// Profile is one line of profiles.conf: who, to whom, how, how often.
type Profile struct {
	ID, Src, Dst, Fam, Kind string
	Port                    int
	Every                   time.Duration
	Opts                    map[string]string
	Expect                  string // allow or deny
	ok, fail, good, bad     atomic.Int64
	bytes                   atomic.Int64
	last                    atomic.Value
}

func readProfiles(file string) ([]*Profile, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []*Profile
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fs := strings.Fields(line)
		if len(fs) == 0 {
			continue
		}
		if len(fs) < 6 {
			return nil, fmt.Errorf("%s:%d: want src dst fam kind port every [key=value...]", file, n)
		}
		port, _ := strconv.Atoi(fs[4])
		every, err := time.ParseDuration(fs[5])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: every %q: %v", file, n, fs[5], err)
		}
		p := &Profile{ID: fmt.Sprintf("%d", n), Src: fs[0], Dst: fs[1], Fam: fs[2], Kind: fs[3], Port: port, Every: every, Opts: map[string]string{}, Expect: "allow"}
		for _, kv := range fs[6:] {
			k, v, _ := strings.Cut(kv, "=")
			p.Opts[k] = v
		}
		if e := p.Opts["expect"]; e != "" {
			p.Expect = e
		}
		switch p.Kind {
		case "http", "tcp", "udp", "bulk", "stream", "voip", "dns", "ping", "mdns", "ssdp", "scan":
		default:
			return nil, fmt.Errorf("%s:%d: kind %q", file, n, p.Kind)
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

func gen(hostsFile, profFile string, scale float64, statsFile string) error {
	hosts, _, err := readHosts(hostsFile)
	if err != nil {
		return err
	}
	profs, err := readProfiles(profFile)
	if err != nil {
		return err
	}
	for _, p := range profs {
		if hosts[p.Src] == nil || (hosts[p.Dst] == nil && p.Kind != "mdns" && p.Kind != "ssdp") {
			return fmt.Errorf("profile %s: unknown host %s or %s", p.ID, p.Src, p.Dst)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	start := time.Now()
	var wg sync.WaitGroup
	for _, p := range profs {
		wg.Add(1)
		go func(p *Profile) {
			defer wg.Done()
			// Spread the first runs over the first interval, so the start is not one burst.
			wait := time.Duration(mrand.Int64N(int64(p.Every)+1)) / 2
			fam := 4
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				switch p.Fam {
				case "v4":
					fam = 4
				case "v6":
					fam = 6
				default:
					fam = 10 - fam // alternate: 4, 6, 4, ...
				}
				runProfile(ctx, hosts, p, fam)
				every := time.Duration(float64(p.Every) / scale)
				// 30 % jitter either way, so flows don't line up.
				wait = every + time.Duration((mrand.Float64()*0.6-0.3)*float64(every))
			}
		}(p)
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		writeStats(statsFile, profs, start, scale)
		select {
		case <-ctx.Done():
			wg.Wait()
			writeStats(statsFile, profs, start, scale)
			return nil
		case <-tick.C:
		}
	}
}

type statsRow struct {
	Profile, Src, Dst, Kind, Expect string
	Port                            int
	OK, Fail, AsExpected, Unexpected int64
	Bytes                           int64
	Last                            string
}

func writeStats(file string, profs []*Profile, start time.Time, scale float64) {
	if file == "" {
		return
	}
	out := struct {
		Started string
		Seconds int
		Scale   float64
		Rows    []statsRow
	}{start.UTC().Format(time.RFC3339), int(time.Since(start).Seconds()), scale, nil}
	for _, p := range profs {
		last, _ := p.last.Load().(string)
		out.Rows = append(out.Rows, statsRow{p.ID, p.Src, p.Dst, p.Kind, p.Expect, p.Port, p.ok.Load(), p.fail.Load(), p.good.Load(), p.bad.Load(), p.bytes.Load(), last})
	}
	b, _ := json.MarshalIndent(out, "", " ")
	os.WriteFile(file+".tmp", b, 0o644)
	os.Rename(file+".tmp", file)
}

func (p *Profile) note(ok bool, detail string) {
	if ok {
		p.ok.Add(1)
	} else {
		p.fail.Add(1)
	}
	if ok == (p.Expect == "allow") {
		p.good.Add(1)
	} else {
		p.bad.Add(1)
	}
	p.last.Store(time.Now().UTC().Format("15:04:05") + " " + detail)
}

func optInt(p *Profile, k string, def int64) int64 {
	s := p.Opts[k]
	if s == "" {
		return def
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "k"):
		mult, s = 1<<10, strings.TrimSuffix(s, "k")
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return v * mult
}

func optDur(p *Profile, k string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(p.Opts[k]); err == nil {
		return d
	}
	return def
}

func runProfile(ctx context.Context, hosts map[string]*Host, p *Profile, fam int) {
	src := hosts[p.Src]
	var dst netip.Addr
	if h := hosts[p.Dst]; h != nil {
		a, ok := h.Addr(fam)
		if !ok {
			if p.Fam == "both" { // a host with one family: use the one it has
				fam = 10 - fam
				a, ok = h.Addr(fam)
			}
			if !ok {
				p.note(false, fmt.Sprintf("%s has no IPv%d address", h.Name, fam))
				return
			}
		}
		dst = a
	}
	ap := netip.AddrPortFrom(dst, uint16(p.Port))
	famS := fmt.Sprintf("IPv%d", fam)
	switch p.Kind {
	case "http", "tcp":
		tok, err := probeTCP(src.Name, ap, 5*time.Second)
		if err != nil {
			p.note(false, famS+" "+shortErr(err))
			return
		}
		p.note(true, famS+" "+tok)
	case "udp":
		tok, err := probeUDP(src.Name, ap, 3*time.Second)
		if err != nil {
			p.note(false, famS+" "+shortErr(err))
			return
		}
		p.note(true, famS+" "+tok)
	case "bulk":
		n, err := bulk(src.Name, ap, optInt(p, "bytes", 5<<20), optInt(p, "rate", 2<<20))
		p.bytes.Add(n)
		p.note(err == nil, fmt.Sprintf("%s %d bytes %v", famS, n, errOr(err)))
	case "stream":
		n, err := stream(ctx, src.Name, ap, optDur(p, "duration", 5*time.Minute), optInt(p, "rate", 32<<10))
		p.bytes.Add(n)
		p.note(err == nil, fmt.Sprintf("%s %d bytes %v", famS, n, errOr(err)))
	case "voip":
		n, err := voip(ctx, src.Name, ap, optDur(p, "duration", 30*time.Second))
		p.bytes.Add(n)
		p.note(err == nil, fmt.Sprintf("%s %d bytes %v", famS, n, errOr(err)))
	case "dns":
		names := strings.Split(p.Opts["names"], ",")
		name := names[mrand.IntN(len(names))]
		got, err := dnsQuery(src.Name, ap, name, fam)
		p.note(err == nil, fmt.Sprintf("%s %s %s %v", famS, name, got, errOr(err)))
	case "ping":
		out, err := exec.CommandContext(ctx, "ip", "netns", "exec", src.Name, "ping", "-c", "3", "-i", "0.5", "-W", "2", dst.String()).CombinedOutput()
		p.note(err == nil, famS+" "+lastLine(string(out)))
	case "mdns", "ssdp":
		err := multicast(src.Name, p.Kind, fam)
		p.note(err == nil, famS+" "+p.Kind+" "+errOr(err))
	case "scan":
		ports := strings.Split(p.Opts["ports"], ",")
		open := 0
		for _, ps := range ports {
			pn, _ := strconv.Atoi(ps)
			if c, err := dial(src.Name, "tcp", netip.AddrPortFrom(dst, uint16(pn)), 1500*time.Millisecond); err == nil {
				open++
				c.Close()
			}
		}
		p.note(open > 0, fmt.Sprintf("%s %d of %d ports answered", famS, open, len(ports)))
	}
}

func errOr(err error) string {
	if err == nil {
		return "ok"
	}
	return shortErr(err)
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// bulk downloads n bytes over HTTP, read at most rate bytes a second.
func bulk(src string, ap netip.AddrPort, n, rate int64) (int64, error) {
	c, err := dial(src, "tcp", ap, 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Duration(float64(n)/float64(rate)*1.5+30) * time.Second))
	fmt.Fprintf(c, "GET /bulk?bytes=%d HTTP/1.0\r\nHost: netlab\r\n\r\n", n)
	return paced(c, rate)
}

func paced(r io.Reader, rate int64) (int64, error) {
	var total int64
	buf := make([]byte, 16<<10)
	t0 := time.Now()
	for {
		k, err := r.Read(buf)
		total += int64(k)
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		if ahead := time.Duration(float64(total)/float64(rate)*float64(time.Second)) - time.Since(t0); ahead > 0 {
			time.Sleep(ahead)
		}
	}
}

// stream holds one TCP connection open, sending rate bytes a second, like a video or a backup trickle.
func stream(ctx context.Context, src string, ap netip.AddrPort, d time.Duration, rate int64) (int64, error) {
	c, err := dial(src, "tcp", ap, 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	chunk := make([]byte, max(rate/10, 64))
	rand.Read(chunk)
	end := time.Now().Add(d)
	var total int64
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for time.Now().Before(end) {
		select {
		case <-ctx.Done():
			return total, nil
		case <-t.C:
		}
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		k, err := c.Write(chunk)
		total += int64(k)
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// voip is a call: an answered "Q" first, then 50 packets a second of 172 bytes each way's worth, one way.
func voip(ctx context.Context, src string, ap netip.AddrPort, d time.Duration) (int64, error) {
	if _, err := probeUDP(src, ap, 3*time.Second); err != nil {
		return 0, err
	}
	c, err := dial(src, "udp", ap, 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	pkt := make([]byte, 172)
	pkt[0] = 'M'
	end := time.Now().Add(d)
	var total int64
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for time.Now().Before(end) {
		select {
		case <-ctx.Done():
			return total, nil
		case <-t.C:
		}
		k, _ := c.Write(pkt)
		total += int64(k)
	}
	return total, nil
}

// dnsQuery asks the server for one name's A or AAAA records. The message is built by hand (RFC 1035), as the lab's
// tool needs no more than a question and the addresses in the answer.
func dnsQuery(src string, server netip.AddrPort, name string, fam int) (string, error) {
	qt := uint16(1)
	if fam == 6 {
		qt = 28
	}
	var idb [2]byte
	rand.Read(idb[:])
	q := dnsQuestion(idb, name, qt, true)
	c, err := dial(src, "udp", server, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	buf := make([]byte, 1500)
	for try := 0; try < 2; try++ {
		c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		c.Write(q)
		n, err := c.Read(buf)
		if err != nil || n < 12 || buf[0] != idb[0] || buf[1] != idb[1] {
			continue
		}
		if rc := buf[3] & 0x0f; rc != 0 {
			return "", fmt.Errorf("rcode %d", rc)
		}
		got, err := dnsAnswers(buf[:n])
		if err != nil {
			return "", err
		}
		if len(got) == 0 {
			return "", errors.New("no address in the answer")
		}
		return strings.Join(got, ","), nil
	}
	return "", errors.New("no answer")
}

func dnsQuestion(id [2]byte, name string, qt uint16, rd bool) []byte {
	b := []byte{id[0], id[1], 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if rd {
		b[2] = 1
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, byte(qt>>8), byte(qt), 0, 1)
}

// dnsSkipName returns the offset after a name at off, following no pointers (a pointer ends a name).
func dnsSkipName(m []byte, off int) (int, error) {
	for off < len(m) {
		l := int(m[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			return off + 2, nil
		}
		off += 1 + l
	}
	return 0, errors.New("short message")
}

func dnsAnswers(m []byte) ([]string, error) {
	qd := int(m[4])<<8 | int(m[5])
	an := int(m[6])<<8 | int(m[7])
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = dnsSkipName(m, off); err != nil {
			return nil, err
		}
		off += 4
	}
	var got []string
	for i := 0; i < an; i++ {
		if off, err = dnsSkipName(m, off); err != nil {
			return nil, err
		}
		if off+10 > len(m) {
			return nil, errors.New("short answer")
		}
		typ := int(m[off])<<8 | int(m[off+1])
		rdl := int(m[off+8])<<8 | int(m[off+9])
		off += 10
		if off+rdl > len(m) {
			return nil, errors.New("short record")
		}
		switch {
		case typ == 1 && rdl == 4:
			got = append(got, netip.AddrFrom4([4]byte(m[off:off+4])).String())
		case typ == 28 && rdl == 16:
			got = append(got, netip.AddrFrom16([16]byte(m[off:off+16])).String())
		}
		off += rdl
	}
	return got, nil
}

// multicast sends one mDNS query or SSDP search on the host's own link: local chatter the box sees and doesn't
// forward.
func multicast(src, kind string, fam int) error {
	var dst string
	var payload []byte
	switch {
	case kind == "mdns" && fam == 4:
		dst = "224.0.0.251:5353"
	case kind == "mdns":
		dst = "[ff02::fb%eth0]:5353"
	case fam == 4:
		dst = "239.255.255.250:1900"
	default:
		dst = "[ff02::c%eth0]:1900"
	}
	if kind == "mdns" {
		payload = dnsQuestion([2]byte{}, "_googlecast._tcp.local", 12, false)
	} else {
		payload = []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	}
	return inNS(src, func() error {
		c, err := net.Dial("udp", dst)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Write(payload)
		return err
	})
}

// ---- status ----

func status(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var s struct {
		Started string
		Seconds int
		Scale   float64
		Rows    []statsRow
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	fmt.Printf("generator: started %s, %d s ago, scale %.2f\n", s.Started, s.Seconds, s.Scale)
	sort.SliceStable(s.Rows, func(i, j int) bool { return s.Rows[i].Src < s.Rows[j].Src })
	var ok, fail, good, bad, bytes int64
	fmt.Printf("%-13s %-13s %-7s %-6s %-6s %6s %6s %6s %10s  %s\n", "source", "destination", "kind", "port", "expect", "ok", "fail", "unexp", "bytes", "last")
	for _, r := range s.Rows {
		fmt.Printf("%-13s %-13s %-7s %-6d %-6s %6d %6d %6d %10d  %s\n", r.Src, r.Dst, r.Kind, r.Port, r.Expect, r.OK, r.Fail, r.Unexpected, r.Bytes, trim(r.Last, 70))
		ok, fail, good, bad, bytes = ok+r.OK, fail+r.Fail, good+r.AsExpected, bad+r.Unexpected, bytes+r.Bytes
	}
	min := math.Max(float64(s.Seconds)/60, 1.0/60)
	fmt.Printf("total: %d flows (%.1f a minute), %d succeeded, %d failed; %d as expected, %d not; %d bytes\n", ok+fail, float64(ok+fail)/min, ok, fail, good, bad, bytes)
	return nil
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: netlab-agent serve|gen|matrix|status [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	hostsFile := fs.String("hosts", "/root/netlab/hosts.conf", "hosts file")
	profFile := fs.String("profiles", "/root/netlab/profiles.conf", "traffic profiles")
	matrixFile := fs.String("matrix", "/root/netlab/matrix.conf", "policy matrix")
	scale := fs.Float64("scale", 1, "rate multiplier for every profile")
	statsFile := fs.String("stats", "/run/netlab/stats.json", "where gen writes its counts")
	fs.StringVar(&addrDir, "addr-dir", addrDir, "where the DHCP clients' addresses are written")
	fs.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(*hostsFile)
	case "gen":
		if *scale <= 0 || *scale > 20 {
			err = errors.New("scale must be above 0 and at most 20")
			break
		}
		err = gen(*hostsFile, *profFile, *scale, *statsFile)
	case "matrix":
		os.Exit(matrix(*hostsFile, *matrixFile))
	case "status":
		err = status(*statsFile)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netlab-agent:", err)
		os.Exit(1)
	}
}
