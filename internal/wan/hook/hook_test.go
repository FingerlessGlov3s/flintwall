package hook

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func quietServer(t *testing.T, max int64) (*Server, string) {
	t.Helper()
	s := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.allow = func(net.Conn) bool { return true } // tests don't run as root
	if max > 0 {
		s.maxMessage = max
	}
	dir, err := os.MkdirTemp("", "fw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "h.sock")
	if err := s.Listen(sock); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.ln.Close() })
	return s, sock
}

type got struct {
	mu   sync.Mutex
	list []string
}

func (g *got) add(m Message) { g.mu.Lock(); g.list = append(g.list, m.Owner); g.mu.Unlock() }
func (g *got) all() string   { g.mu.Lock(); defer g.mu.Unlock(); return strings.Join(g.list, ",") }

// A message over the size limit is refused, not read into memory. Control: a small one is
// delivered and answered. (Unix socket: there is no IPv4 or IPv6 in this path.)
func TestOversizeMessageIsRefused(t *testing.T) {
	s, sock := quietServer(t, 2048)
	var g got
	s.Handle("dhcpcd", g.add)
	serveNow(t, s)
	if err := Send(sock, Message{Kind: "dhcpcd", Owner: "small"}); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := Send(sock, Message{Kind: "dhcpcd", Owner: "big", Env: map[string]string{"new_domain_search": strings.Repeat("x", 8192)}}); err == nil {
		t.Error("an oversize message was answered ok")
	}
	if g.all() != "small" {
		t.Errorf("delivered: %q, want only the small one", g.all())
	}
}

// A handler that panics is contained: the sender is told it failed and the next message is
// still delivered. Control: the next message, to a handler that works.
func TestPanickingHandlerIsContained(t *testing.T) {
	s, sock := quietServer(t, 0)
	var g got
	s.Handle("bad", func(Message) { panic("malformed option") })
	s.Handle("dhcpcd", g.add)
	serveNow(t, s)
	if err := Send(sock, Message{Kind: "bad"}); err == nil {
		t.Error("a panicking handler was answered ok")
	}
	if err := Send(sock, Message{Kind: "dhcpcd", Owner: "after"}); err != nil {
		t.Fatalf("the server did not survive: %v", err)
	}
	if g.all() != "after" {
		t.Errorf("delivered: %q", g.all())
	}
}

// Hooks sent before Serve are taken (the sender is answered) and delivered in order when it
// starts, to handlers registered in between. Control: one sent after is delivered at once.
func TestHooksBeforeServeAreKept(t *testing.T) {
	s, sock := quietServer(t, 0)
	for _, o := range []string{"first", "second"} {
		if err := Send(sock, Message{Kind: "dhcpcd", Owner: o}); err != nil {
			t.Fatalf("%s: a hook before Serve was not taken: %v", o, err)
		}
	}
	var g got
	s.Handle("dhcpcd", g.add) // registered after the hooks arrived
	if g.all() != "" {
		t.Fatal("delivered before Serve")
	}
	serveNow(t, s)
	deadline := time.Now().Add(5 * time.Second)
	for g.all() != "first,second" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if g.all() != "first,second" {
		t.Fatalf("delivered %q, want first,second", g.all())
	}
	if err := Send(sock, Message{Kind: "dhcpcd", Owner: "third"}); err != nil {
		t.Fatal(err)
	}
	if g.all() != "first,second,third" {
		t.Errorf("delivered %q", g.all())
	}
}

// serveNow starts Serve and waits until it has taken over.
func serveNow(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s.mu.Lock()
		r := s.ready
		s.mu.Unlock()
		if r {
			return
		}
	}
	t.Fatal("Serve never became ready")
}
