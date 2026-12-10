package logd

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// collector is a syslog or GELF server for the tests: TCP, or TLS with tlsConf, framed by octet
// counting or, for GELF, by NUL. It can be stopped and started again on the same address, which is
// how a collector outage is made.
type collector struct {
	t       *testing.T
	network string // tcp4 or tcp6
	addr    string
	gelf    bool
	tlsConf *tls.Config

	mu    sync.Mutex
	msgs  []string
	l     net.Listener
	conns []net.Conn
}

func newCollector(t *testing.T, network string, gelf bool) *collector {
	c := &collector{t: t, network: network, gelf: gelf}
	c.start()
	t.Cleanup(c.stop)
	return c
}

func (c *collector) start() {
	c.t.Helper()
	addr := c.addr
	if addr == "" {
		addr = "127.0.0.1:0"
		if c.network == "tcp6" {
			addr = "[::1]:0"
		}
	}
	var l net.Listener
	var err error
	for i := 0; i < 50; i++ {
		if l, err = net.Listen(c.network, addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		c.t.Fatal(err)
	}
	if c.tlsConf != nil {
		l = tls.NewListener(l, c.tlsConf)
	}
	c.mu.Lock()
	c.l, c.addr = l, l.Addr().String()
	c.mu.Unlock()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.conns = append(c.conns, conn)
			c.mu.Unlock()
			go c.read(conn)
		}
	}()
}

func (c *collector) read(conn net.Conn) {
	r := bufio.NewReader(conn)
	for {
		var msg string
		if c.gelf {
			b, err := r.ReadBytes(0)
			if err != nil {
				return
			}
			msg = string(b[:len(b)-1])
		} else {
			n, err := r.ReadString(' ')
			if err != nil {
				return
			}
			size, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil {
				c.t.Errorf("bad frame length %q", n)
				return
			}
			b := make([]byte, size)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			msg = string(b)
		}
		c.mu.Lock()
		c.msgs = append(c.msgs, msg)
		c.mu.Unlock()
	}
}

func (c *collector) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.l != nil {
		c.l.Close()
		c.l = nil
	}
	for _, conn := range c.conns {
		conn.Close()
	}
	c.conns = nil
}

func (c *collector) host() string {
	h, _, _ := net.SplitHostPort(c.addr)
	return h
}

func (c *collector) port() int {
	_, p, _ := net.SplitHostPort(c.addr)
	n, _ := strconv.Atoi(p)
	return n
}

func (c *collector) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.msgs...)
}

// wait waits for at least n messages that match.
func (c *collector) wait(n int, match func(string) bool, d time.Duration) []string {
	c.t.Helper()
	deadline := time.Now().Add(d)
	for {
		var out []string
		for _, m := range c.got() {
			if match == nil || match(m) {
				out = append(out, m)
			}
		}
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

var seqRe = regexp.MustCompile(`sequenceId="(\d+)"|"_sequence":(\d+)|\bseq=(\d+)`)

// seqOf reads a message's sequence number, or 0 for one with none, such as a drop notice.
func seqOf(m string) uint64 {
	s := seqRe.FindStringSubmatch(m)
	if s == nil {
		return 0
	}
	for _, g := range s[1:] {
		if g != "" {
			n, _ := strconv.ParseUint(g, 10, 64)
			return n
		}
	}
	return 0
}

func hasText(s string) func(string) bool {
	return func(m string) bool { return strings.Contains(m, s) }
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// checkInOrder says whether messages arrived with sequence numbers from first, each one more than the
// last, with nothing missing and nothing twice.
func checkInOrder(t *testing.T, msgs []string, first uint64) {
	t.Helper()
	want := first
	for _, m := range msgs {
		s := seqOf(m)
		if s == 0 {
			continue
		}
		if s != want {
			t.Fatalf("sequence %d where %d was due: %q", s, want, m)
		}
		want++
	}
}
