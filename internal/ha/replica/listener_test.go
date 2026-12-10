package replica

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
)

// Tests for the replicator's listener (A-1110). They drive serve and Run with a fake
// listener whose connections are in-memory pipes, so there is no real network, no port to race for,
// and the waits between retries are replaced by a hook.

type fakeLn struct {
	ch    chan net.Conn
	errs  chan error
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
	slow  time.Duration // how long Close takes to take effect
	mu    sync.Mutex
	isCls bool
}

func newFakeLn(addr string) *fakeLn {
	ap := net.TCPAddrFromAddrPort(mustAddrPort(addr))
	return &fakeLn{ch: make(chan net.Conn, 64), errs: make(chan error, 8), done: make(chan struct{}), addr: ap}
}

func (l *fakeLn) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case e := <-l.errs:
		return nil, e
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *fakeLn) Close() error {
	l.once.Do(func() {
		time.Sleep(l.slow) // a slow close, to expose a new listen racing it
		l.mu.Lock()
		l.isCls = true
		l.mu.Unlock()
		close(l.done)
	})
	return nil
}
func (l *fakeLn) closed() bool   { l.mu.Lock(); defer l.mu.Unlock(); return l.isCls }
func (l *fakeLn) Addr() net.Addr { return l.addr }

// connect hands the server a new connection and returns the client's end.
func (l *fakeLn) connect() net.Conn {
	c, s := net.Pipe()
	l.ch <- s
	return c
}

// serverClosed reports whether the server closed c within d. A timeout means it kept it open.
func serverClosed(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)
}

type bare struct {
	ra, rb *Replicator
	a, b   *box
	ia, ib *Identity
}

// newBare is a pair's two replicators with nothing running.
func newBare(t *testing.T, listen func(string) (net.Listener, error)) *bare {
	t.Helper()
	now := time.Now()
	ka, kb := testKeys(t), testKeys(t)
	ia, err := LoadIdentity(t.TempDir(), now, ka)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := LoadIdentity(t.TempDir(), now, kb)
	reg, _ := hatest.Pair().Config(t)
	a, b := &box{reg: reg, sec: map[string][]byte{}}, &box{reg: reg, sec: map[string][]byte{}}
	a.set(t, rowsA(ib.Fingerprint))
	b.set(t, rowsB(ia.Fingerprint))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mk := func(x *box, id *Identity, keys KeyStore) *Replicator {
		return New(Options{Dir: t.TempDir(), Registry: reg, Identity: id, Keys: keys, Source: x, Applier: x, Secrets: x, Log: log,
			Local:  func() Local { return Local{Role: "active", Priority: 100, Checks: map[string]role.CheckState{}} },
			Listen: listen})
	}
	return &bare{ra: mk(a, ia, ka), rb: mk(b, ib, kb), a: a, b: b, ia: ia, ib: ib}
}

func serveOn(t *testing.T, r *Replicator, s settings) (cancel func(), done <-chan struct{}) {
	t.Helper()
	ctx, c := context.WithCancel(context.Background())
	d := make(chan struct{})
	go func() { r.serve(ctx, s); close(d) }()
	t.Cleanup(func() { c(); <-d })
	return c, d
}

func lnOnce(l *fakeLn) func(string) (net.Listener, error) {
	return func(string) (net.Listener, error) { return l, nil }
}

func within(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); time.Now().Before(deadline); runtime.Gosched() {
		if f() {
			return
		}
	}
	t.Fatalf("%s: never happened", what)
}

// A connection that never sends a TLS hello is closed after the handshake timeout.
func TestServeHandshakeTimeout(t *testing.T) {
	l := newFakeLn("[2001:db8::2]:7000")
	p := newBare(t, lnOnce(l))
	p.rb.hsTimeout = 50 * time.Millisecond
	serveOn(t, p.rb, p.rb.settings())
	idle := l.connect()
	if !serverClosed(idle, 5*time.Second) {
		t.Fatal("a connection that sent nothing was never closed")
	}
}

// Connections that fail the handshake leave nothing behind. Control: the listener served
// each of them (the junk was read and the connection closed).
func TestServeFreesRefusedConnections(t *testing.T) {
	l := newFakeLn("192.0.2.2:7000")
	p := newBare(t, lnOnce(l))
	serveOn(t, p.rb, p.rb.settings())
	base := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		c := l.connect()
		go c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		if !serverClosed(c, 5*time.Second) {
			t.Fatalf("connection %d: the refused handshake didn't close it", i)
		}
	}
	within(t, "the refused connections' goroutines end", 5*time.Second, func() bool { return runtime.NumGoroutine() <= base+2 })
}

// At most maxAccepted connections are held at once; the one past that is closed at once. Control:
// the first maxAccepted stay open, and a slot freed by a closing connection is reused.
func TestServeCapsConnections(t *testing.T) {
	l := newFakeLn("192.0.2.2:7000")
	p := newBare(t, lnOnce(l))
	p.rb.hsTimeout = time.Hour
	serveOn(t, p.rb, p.rb.settings())
	var held []net.Conn
	for i := 0; i < maxAccepted; i++ {
		c := l.connect()
		held = append(held, c)
		if serverClosed(c, 100*time.Millisecond) {
			t.Fatalf("connection %d, within the cap, was closed", i)
		}
	}
	if extra := l.connect(); !serverClosed(extra, 5*time.Second) {
		t.Fatal("a connection past the cap was held")
	}
	held[0].Close() // frees a slot
	within(t, "a freed slot is reused", 5*time.Second, func() bool {
		c := l.connect()
		defer c.Close()
		return !serverClosed(c, 100*time.Millisecond)
	})
}

// A connection that passed the handshake but then goes quiet is closed. Control: it was
// accepted first (the handshake passed and its message was received).
func TestServeIdleConnection(t *testing.T) {
	l := newFakeLn("[2001:db8::2]:7000")
	p := newBare(t, lnOnce(l))
	p.rb.idleTimeout = time.Second
	serveOn(t, p.rb, p.rb.settings())
	raw := l.connect()
	conn := tls.Client(raw, p.ra.tls(p.ra.settings()))
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(`{"type":"ack","ok":true}` + "\n")); err != nil {
		t.Fatal(err)
	}
	within(t, "the message is received", 5*time.Second, func() bool {
		p.rb.mu.Lock()
		defer p.rb.mu.Unlock()
		return p.rb.acked.Type == "ack"
	})
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a quiet connection was never closed")
	}
}

// A failed Listen is retried with a growing wait, on IPv4 and IPv6, and the listener then
// serves.
func TestServeRetriesListen(t *testing.T) {
	for _, local := range []string{"198.51.100.2", "2001:db8::2"} {
		t.Run(local, func(t *testing.T) {
			l := newFakeLn(hostPort(local, 7000))
			var mu sync.Mutex
			var addrs []string
			listen := func(a string) (net.Listener, error) {
				mu.Lock()
				defer mu.Unlock()
				addrs = append(addrs, a)
				if len(addrs) < 3 {
					return nil, errors.New("address not available")
				}
				return l, nil
			}
			p := newBare(t, listen)
			var waits []time.Duration
			var wmu sync.Mutex
			p.rb.wait = func(ctx context.Context, d time.Duration) { wmu.Lock(); waits = append(waits, d); wmu.Unlock() }
			p.rb.hsTimeout = 50 * time.Millisecond
			s := p.rb.settings()
			s.local = local
			serveOn(t, p.rb, s)
			c := l.connect()
			if !serverClosed(c, 5*time.Second) {
				t.Fatal("the listener never came up after the failed listens")
			}
			mu.Lock()
			defer mu.Unlock()
			for _, a := range addrs {
				if a != hostPort(local, s.port) {
					t.Errorf("listened on %q, want %q", a, hostPort(local, s.port))
				}
			}
			wmu.Lock()
			defer wmu.Unlock()
			if len(waits) != 2 || waits[0] != retryMin || waits[1] != 2*retryMin {
				t.Errorf("waits between listens = %v, want [%v %v]", waits, retryMin, 2*retryMin)
			}
		})
	}
}

// An Accept error that isn't the listener closing (descriptors ran out, say) makes the
// replicator listen again, not stop for good.
func TestServeSurvivesAcceptError(t *testing.T) {
	first, second := newFakeLn("192.0.2.2:7000"), newFakeLn("192.0.2.2:7000")
	var mu sync.Mutex
	n := 0
	listen := func(string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n == 1 {
			return first, nil
		}
		return second, nil
	}
	p := newBare(t, listen)
	p.rb.wait = func(context.Context, time.Duration) {}
	p.rb.hsTimeout = 50 * time.Millisecond
	serveOn(t, p.rb, p.rb.settings())
	first.errs <- errors.New("accept: too many open files")
	c := second.connect()
	if !serverClosed(c, 5*time.Second) {
		t.Fatal("nothing served after an Accept error")
	}
	if !first.closed() {
		t.Error("the failed listener was left open")
	}
}

// Cancelling ends serve with its listener closed, and no more listens follow.
func TestServeStopsWhenCancelled(t *testing.T) {
	l := newFakeLn("192.0.2.2:7000")
	listening := make(chan struct{})
	p := newBare(t, func(string) (net.Listener, error) { close(listening); return l, nil })
	cancel, done := serveOn(t, p.rb, p.rb.settings())
	<-listening
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve didn't return")
	}
	if !l.closed() {
		t.Error("the listener was left open")
	}
}

// Runtime-rate and runtime-state-sync are applied through SetRate and don't restart the
// listener; a change that does (the peer address) closes the old listener before the new listen.
func TestRunRestartsOnlyForConnectionSettings(t *testing.T) {
	var mu sync.Mutex
	var live []*fakeLn
	var overlap bool
	listen := func(a string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		for _, o := range live {
			if !o.closed() {
				overlap = true
				return nil, errors.New("address already in use")
			}
		}
		l := newFakeLn(a)
		l.slow = 20 * time.Millisecond
		live = append(live, l)
		return l, nil
	}
	p := newBare(t, listen)
	p.rb.poll = time.Millisecond
	p.rb.o.Dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("nobody listens") }
	starts := make(chan settings, 16)
	p.rb.onStart = func(s settings) { starts <- s }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.rb.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	<-starts

	setRate := func(n int) {
		p.b.set(t, rowsB(p.ia.Fingerprint).Set("/system/ha/sync", hatest.M{"runtime-rate": n}))
		within(t, "the rate is read", 5*time.Second, func() bool {
			p.rb.Runtime.mu.Lock()
			defer p.rb.Runtime.mu.Unlock()
			return p.rb.Runtime.Rate == n
		})
	}
	setRate(50)
	setRate(60) // Run is sequential: the iteration for 50 is complete once 60 is read
	select {
	case s := <-starts:
		t.Fatalf("a runtime-rate change restarted the listener: %+v", s)
	default:
	}

	// Control: a change to the peer address does restart, with the old listener closed first.
	p.b.set(t, rowsB(p.ia.Fingerprint).Set("/system/ha/sync", hatest.M{"runtime-rate": 60, "peer-address": "198.51.100.9"}))
	select {
	case <-starts:
	case <-time.After(5 * time.Second):
		t.Fatal("a peer-address change didn't restart")
	}
	within(t, "the second listener", 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(live) == 2
	})
	mu.Lock()
	defer mu.Unlock()
	if overlap {
		t.Error("the new listen ran while the old listener was still open")
	}
}

func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
