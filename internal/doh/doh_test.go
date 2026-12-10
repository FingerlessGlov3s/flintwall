package doh

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// query is a question for www.example.com A, with an id.
func query(id uint16) []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	binary.BigEndian.PutUint16(q, id)
	return q
}

// server answers RFC 8484 by echoing the question with QR set, and records what it saw.
func server(t *testing.T, seen *[]string) *httptest.Server {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q []byte
		if r.Method == http.MethodGet {
			q, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		} else {
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "type", 415)
				return
			}
			q, _ = io.ReadAll(r.Body)
		}
		*seen = append(*seen, r.Method+" "+string(rune('0'+binary.BigEndian.Uint16(q))))
		q[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	}))
	t.Cleanup(s.Close)
	return s
}

func caFile(t *testing.T, s *httptest.Server) string {
	p := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o644)
	return p
}

// The ID goes as 0 on the wire, as RFC 8484 asks, and comes back as the asker's. POST and GET each
// reach the server. A dead first upstream falls through to the next, and a certificate no CA given
// vouches for isn't trusted, which is the control.
func TestExchange(t *testing.T) {
	var seen []string
	s := server(t, &seen)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, method := range []string{"post", "get"} {
		seen = nil
		f, err := New(Config{Upstreams: []Upstream{{URL: "https://127.0.0.1:1/dns-query"}, {URL: "https://example.com:" + port + "/dns-query", Addrs: []string{"127.0.0.1"}}},
			Method: method, Timeout: "2s", CAFiles: []string{caFile(t, s)}}, log)
		if err != nil {
			t.Fatal(err)
		}
		a, err := f.Exchange(context.Background(), query(4242))
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if binary.BigEndian.Uint16(a) != 4242 || a[2]&0x80 == 0 {
			t.Errorf("%s: answer %x", method, a[:4])
		}
		want := map[string]string{"post": "POST 0", "get": "GET 0"}[method]
		if len(seen) != 1 || seen[0] != want {
			t.Errorf("%s: the server saw %v, want [%s]", method, seen, want)
		}
	}
	empty := filepath.Join(t.TempDir(), "none.pem")
	os.WriteFile(empty, nil, 0o644)
	f, err := New(Config{Upstreams: []Upstream{{URL: "https://example.com:" + port + "/dns-query", Addrs: []string{"127.0.0.1"}}}, Timeout: "2s",
		CAFiles: []string{empty}}, log)
	if err != nil {
		t.Fatal(err)
	}
	{
		if _, err := f.Exchange(context.Background(), query(1)); err == nil {
			t.Error("an untrusted certificate was accepted")
		}
	}
	if _, err := New(Config{Upstreams: []Upstream{{URL: "https://dns.example.net/dns-query"}}}, log); err == nil {
		t.Error("a host name with no address was taken: the forwarder would have to ask unbound")
	}
}

// The timeout moves on from a server that never answers: within it the next answers, and with a
// timeout longer than the wait, the slow one answers first, which is the control.
func TestTimeout(t *testing.T) {
	var seen []string
	fast := server(t, &seen)
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(700 * time.Millisecond)
		q, _ := io.ReadAll(r.Body)
		q[2] |= 0x80
		q[3] = 5 // REFUSED, so which answered can be told
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	}))
	defer slow.Close()
	pool := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(pool, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fast.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: slow.Certificate().Raw})...), 0o644)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ups := []Upstream{{URL: "https://" + slow.Listener.Addr().String() + "/dns-query"}, {URL: "https://" + fast.Listener.Addr().String() + "/dns-query"}}
	for _, c := range []struct {
		timeout string
		rcode   byte
	}{{"200ms", 0}, {"3s", 5}} {
		f, err := New(Config{Upstreams: ups, Timeout: c.timeout, CAFiles: []string{pool}}, log)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		a, err := f.Exchange(context.Background(), query(3))
		if err != nil || a[3]&0x0f != c.rcode {
			t.Errorf("timeout %s: rcode %v, %v, after %s", c.timeout, a, err, time.Since(start))
		}
	}
}

func TestTruncate(t *testing.T) {
	a := append(query(7), make([]byte, 2000)...)
	binary.BigEndian.PutUint16(a[6:], 3)
	tr := Truncate(a)
	if len(tr) != len(query(7)) || tr[2]&0x02 == 0 || binary.BigEndian.Uint16(tr[6:]) != 0 || binary.BigEndian.Uint16(tr[4:]) != 1 {
		t.Errorf("truncated %x", tr)
	}
	sf := servfail(query(9))
	if sf[3]&0x0f != 2 || sf[2]&0x80 == 0 || sf[2]&0x02 != 0 || binary.BigEndian.Uint16(sf) != 9 {
		t.Errorf("servfail %x", sf[:4])
	}
}

// freeAddr is a loopback address with a free UDP and TCP port, for Serve to take.
func freeAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		pc.Close()
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

// serving starts a forwarder on a loopback address against one working upstream.
func serving(t *testing.T, cfg Config, hook ...func([]byte)) (*Forwarder, string) {
	t.Helper()
	var seen []string
	s := server(t, &seen)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	addr := freeAddr(t)
	cfg.Listen = []string{addr}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = []Upstream{{URL: "https://example.com:" + port + "/dns-query", Addrs: []string{"127.0.0.1"}}}
	}
	if cfg.Timeout == "" {
		cfg.Timeout = "2s"
	}
	if len(cfg.CAFiles) == 0 {
		cfg.CAFiles = []string{caFile(t, s)}
	}
	f, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(hook) > 0 {
		f.testHook = hook[0]
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 100; i++ { // wait for the listeners
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return f, addr
}

func udpAsk(t *testing.T, addr string, q []byte) []byte { return udpAskWait(t, addr, q, 3*time.Second) }

func udpAskWait(t *testing.T, addr string, q []byte, wait time.Duration) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	c.Write(q)
	b := make([]byte, 4096)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

// A query of 0 to 11 bytes isn't a DNS message. It gets no answer and the process lives; the
// controls are a 12-byte header and a full query, which are answered.
func TestShortQueryNoPanic(t *testing.T) {
	for n := 0; n < 12; n++ {
		if a := servfail(make([]byte, n)); a != nil {
			t.Errorf("servfail of %d bytes = %x, want nil", n, a)
		}
	}
	_, addr := serving(t, Config{})
	// Over UDP, then a control proving the process still answers.
	for n := 0; n < 12; n++ {
		if a := udpAskWait(t, addr, make([]byte, n), 250*time.Millisecond); a != nil {
			t.Errorf("UDP %d bytes: answered %x", n, a)
		}
		if a := udpAsk(t, addr, query(uint16(n))); len(a) < 12 || a[2]&0x80 == 0 || binary.BigEndian.Uint16(a) != uint16(n) {
			t.Fatalf("UDP after a %d-byte datagram: %x (the process is gone or deaf)", n, a)
		}
	}
	// Over TCP: frame lengths 0 to 11, each followed on a fresh connection by a good query.
	for n := 0; n < 12; n++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("TCP after a %d-byte frame: %v", n, err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		frame := append([]byte{0, byte(n)}, make([]byte, n)...)
		c.Write(frame)
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err == nil {
			t.Errorf("TCP %d bytes: got an answer", n)
		}
		c.Close()
		c, err = net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("TCP control after %d: %v", n, err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		q := query(77)
		c.Write(append([]byte{0, byte(len(q))}, q...))
		if _, err := io.ReadFull(c, l[:]); err != nil {
			t.Fatalf("TCP control after %d: %v", n, err)
		}
		c.Close()
	}
}

// A handler that panics for any other reason is contained too: the process keeps answering.
func TestHandlerPanicContained(t *testing.T) {
	_, addr := serving(t, Config{}, func(q []byte) {
		if len(q) > 12 && q[12] == 99 {
			panic("boom")
		}
	})
	bad := query(5)
	bad[12] = 99
	udpAskWait(t, addr, bad, 300*time.Millisecond)
	if a := udpAsk(t, addr, query(6)); len(a) < 12 {
		t.Fatalf("UDP deaf after a handler panic: %x", a)
	}
}

// gate is a DoH server whose behaviour the test switches: answering (rcode set by id), or holding
// every request until released. It counts the requests being held at once.
type gate struct {
	*httptest.Server
	block         atomic.Bool
	rcode         byte
	hits, running atomic.Int64
	peak          atomic.Int64
	release       chan struct{}
}

func newGate(t *testing.T, rcode byte) *gate {
	g := &gate{rcode: rcode, release: make(chan struct{})}
	g.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.hits.Add(1)
		n := g.running.Add(1)
		defer g.running.Add(-1)
		for {
			p := g.peak.Load()
			if n <= p || g.peak.CompareAndSwap(p, n) {
				break
			}
		}
		q, _ := io.ReadAll(r.Body)
		if g.block.Load() {
			select {
			case <-g.release:
			case <-r.Context().Done():
				return
			}
		}
		if len(q) >= 12 {
			q[2] |= 0x80
			q[3] = q[3]&0xf0 | g.rcode
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	}))
	t.Cleanup(func() { g.CloseClientConnections(); g.Close() })
	return g
}

func (g *gate) upstream() Upstream {
	return Upstream{URL: "https://" + g.Listener.Addr().String() + "/dns-query"}
}

func caFor(t *testing.T, gs ...*gate) string {
	var b []byte
	for _, g := range gs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.Certificate().Raw})...)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(p, b, 0o644)
	return p
}

func rc(a []byte) int {
	if len(a) < 12 {
		return -1
	}
	return int(a[3] & 0x0f)
}

// A first upstream that answers nothing is remembered as down after a few failures, so later
// queries go straight to the next instead of each waiting out the timeout. Measured before the fix:
// every query took the whole timeout. Controls: the first upstream is asked again once its back-off
// ends and it answers (rcode 5 tells which answered); and when every upstream is down, they are still
// all tried, so one that comes back is used without waiting for its back-off.
func TestDeadUpstreamRemembered(t *testing.T) {
	a, b := newGate(t, 5), newGate(t, 0) // a answers REFUSED, b answers NOERROR
	a.block.Store(true)
	const timeout = 300 * time.Millisecond
	f, err := New(Config{Upstreams: []Upstream{a.upstream(), b.upstream()}, Timeout: timeout.String(), Backoff: "600ms", CAFiles: []string{caFor(t, a, b)}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ask := func() (int, time.Duration) {
		s := time.Now()
		ans, err := f.Exchange(context.Background(), query(1))
		if err != nil {
			return -1, time.Since(s)
		}
		return rc(ans), time.Since(s)
	}
	var total time.Duration
	for i := 0; i < 8; i++ {
		r, d := ask()
		total += d
		t.Logf("query %d: rcode %d in %s", i, r, d.Round(time.Millisecond))
		if r != 0 {
			t.Fatalf("query %d: rcode %d, want the second upstream's 0", i, r)
		}
	}
	t.Logf("8 queries with a blackholed first upstream: %s in all", total.Round(time.Millisecond))
	// After the three that tripped it (each a full timeout), the rest must not wait.
	if limit := 3*timeout + 8*100*time.Millisecond; total > limit {
		t.Errorf("8 queries took %s, want under %s: the dead upstream is asked every time", total, limit)
	}
	if h := a.hits.Load(); h > 4 {
		t.Errorf("the dead upstream was asked %d times in 8 queries, want at most 4 (3 failures, then left alone)", h)
	}
	// Control: it recovers, and once the back-off ends it is preferred again.
	a.block.Store(false)
	close(a.release)
	time.Sleep(700 * time.Millisecond)
	// The first query after the back-off is answered by the healthy upstream and probes the recovered
	// one in the background, so the one after it already finds it back.
	if r, _ := ask(); r != 0 {
		t.Errorf("the query that probes: rcode %d, want 0 from the healthy upstream", r)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		r, _ := ask()
		if r == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a recovered upstream stays down: rcode %d, want 5", r)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r, _ := ask(); r != 5 {
		t.Errorf("a recovered upstream is not kept: rcode %d, want 5", r)
	}
}

// T-DNS-31: the query that probes an upstream whose back-off has ended does not wait on it. The first
// upstream is still blackholed when the back-off ends; the query is answered by the second at once,
// not after the first's timeout. The control is the same query before the back-off ends, and the
// blackhole being asked in the background (it is asked again, so the probe really went out).
func TestProbeDoesNotDelayHealthyUpstream(t *testing.T) {
	a, b := newGate(t, 5), newGate(t, 0)
	a.block.Store(true)
	const timeout = 400 * time.Millisecond
	f, err := New(Config{Upstreams: []Upstream{a.upstream(), b.upstream()}, Timeout: timeout.String(), Backoff: "700ms", CAFiles: []string{caFor(t, a, b)}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ask := func() (int, time.Duration) {
		s := time.Now()
		ans, err := f.Exchange(context.Background(), query(1))
		if err != nil {
			return -1, time.Since(s)
		}
		return rc(ans), time.Since(s)
	}
	for i := 0; i < FailuresToDown; i++ {
		ask() // each waits a timeout on the blackhole until it is marked down
	}
	if r, d := ask(); r != 0 || d > timeout/2 {
		t.Fatalf("control: with the first upstream marked down the query took %s, rcode %d", d, r)
	}
	hits := a.hits.Load()
	time.Sleep(800 * time.Millisecond) // the back-off ends
	if r, d := ask(); r != 0 || d > timeout/2 {
		t.Errorf("the query that probes the blackholed upstream took %s (rcode %d), want an answer from the healthy one well inside its %s timeout", d, r, timeout)
	}
	time.Sleep(100 * time.Millisecond)
	if a.hits.Load() <= hits {
		t.Errorf("the blackholed upstream was not probed (still %d requests)", hits)
	}
}

func TestAllDownStillTried(t *testing.T) {
	a, b := newGate(t, 0), newGate(t, 3)
	a.block.Store(true)
	b.block.Store(true)
	f, err := New(Config{Upstreams: []Upstream{a.upstream(), b.upstream()}, Timeout: "150ms", Backoff: "1h", CAFiles: []string{caFor(t, a, b)}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := f.Exchange(context.Background(), query(1)); err == nil {
			t.Fatal("answered by a blackhole")
		}
	}
	close(b.release)
	b.block.Store(false)
	ans, err := f.Exchange(context.Background(), query(1))
	if err != nil || rc(ans) != 3 {
		t.Errorf("every upstream was marked down for an hour, and one that came back wasn't used: %v, %v", ans, err)
	}
}

// The queries being answered at once are capped. Past the cap a query gets SERVFAIL at once
// (the control for the cap is that the ones under it reach the upstream, and that the box answers
// normally after the flood). Measured before the fix: 200 datagrams made 200 upstream requests.
func TestConcurrencyCap(t *testing.T) {
	a := newGate(t, 0)
	a.block.Store(true)
	_, addr := serving(t, Config{Upstreams: []Upstream{a.upstream()}, MaxQueries: 8, Timeout: "5s", CAFiles: []string{caFor(t, a)}})
	const flood = 200
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < flood; i++ {
		conn.Write(query(uint16(i)))
	}
	// The ones past the cap are answered SERVFAIL at once, the rest are held at the upstream.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	failed := 0
	buf := make([]byte, 512)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if rc(buf[:n]) == 2 {
			failed++
		}
	}
	peak := a.peak.Load()
	t.Logf("flood of %d: %d upstream requests at once at most, %d SERVFAILs back at once", flood, peak, failed)
	if peak > 8 {
		t.Errorf("%d queries were in flight at the upstream at once, want at most 8", peak)
	}
	if failed < flood-8-4 { // UDP on loopback can drop a few
		t.Errorf("only %d of %d got SERVFAIL, want about %d", failed, flood, flood-8)
	}
	// Control: held queries finish when the upstream answers, and a query then gets a real answer.
	a.block.Store(false)
	close(a.release)
	time.Sleep(200 * time.Millisecond)
	if ans := udpAsk(t, addr, query(500)); rc(ans) != 0 {
		t.Errorf("after the flood: %x, want a real answer", ans)
	}
}

// An upstream that answers with a redirect is a failure, and the target is never asked.
// The control is the same server's own path, which answers. The redirects are to another path on
// the same https server and to an http URL; the dialer would send both to the configured address.
func TestRedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		q, _ := io.ReadAll(r.Body)
		q[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	})
	mux.HandleFunc("/direct", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		q[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(q)
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/cleartext", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/elsewhere", http.StatusPermanentRedirect)
	})
	s := httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ask := func(path string) error {
		f, err := New(Config{Upstreams: []Upstream{{URL: "https://example.com:" + port + path, Addrs: []string{"127.0.0.1"}}},
			Timeout: "2s", CAFiles: []string{caFile(t, s)}}, log)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Exchange(context.Background(), query(7))
		return err
	}
	if err := ask("/direct"); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, p := range []string{"/moved", "/cleartext"} {
		if err := ask(p); err == nil {
			t.Errorf("%s: a redirect was followed and answered", p)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the redirect target was asked %d times", n)
	}
}
