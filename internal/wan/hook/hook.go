// Package hook carries events from the daemons the core supervises, pppd and dhcpcd, to the
// core. Each daemon runs flintwall-hook as its script, which sends its arguments and
// environment here as one message. Who it's for is said by FLINTWALL_HOOK_KIND, which the
// core puts in the daemon's environment for its scripts, as pppd's `set` and dhcpcd's `env`
// allow, and the socket is only open to root.
package hook

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// DefaultSocket is where the core listens, unless FLINTWALL_HOOK_SOCKET says otherwise.
const DefaultSocket = "/run/flintwall/hook.sock"

// Environment names the core sets for the hook.
const (
	EnvSocket = "FLINTWALL_HOOK_SOCKET"
	EnvKind   = "FLINTWALL_HOOK_KIND"
	EnvOwner  = "FLINTWALL_HOOK_OWNER"
)

// Message is one run of the hook.
type Message struct {
	Kind  string            `json:"kind"`  // pppd or dhcpcd
	Owner string            `json:"owner"` // the row it's for, as the core set it
	Args  []string          `json:"args"`
	Env   map[string]string `json:"env"`
	At    time.Time         `json:"at"`
}

// SocketFromEnv says where to send.
func SocketFromEnv() string {
	if s := os.Getenv(EnvSocket); s != "" {
		return s
	}
	return DefaultSocket
}

// FromProcess makes the message from this process's own arguments and environment.
func FromProcess() Message {
	m := Message{Kind: os.Getenv(EnvKind), Owner: os.Getenv(EnvOwner), Args: os.Args, Env: map[string]string{}, At: time.Now().UTC()}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case EnvSocket, EnvKind, EnvOwner:
			continue
		}
		m.Env[k] = v
	}
	return m
}

// Send delivers a message, and waits up to 5 seconds for the core to take it.
func Send(socket string, m Message) error {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(m); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "ok" {
		return fmt.Errorf("the core answered %q", strings.TrimSpace(line))
	}
	return nil
}

// Handler takes one message. It runs in the connection's goroutine, and the hook waits for
// it, so it only records what happened and leaves any work for later.
type Handler func(Message)

// Server listens for hooks.
type Server struct {
	mu       sync.Mutex
	handlers map[string]Handler
	log      *slog.Logger
	ln       net.Listener
	// ready is set by Serve, once the handlers are registered. Messages that arrive before it are
	// kept in backlog, in order, and delivered then.
	ready   bool
	backlog []Message
	// Unknown counts messages of a kind nothing handles, which a test can read.
	Unknown int
	// allow decides who may speak, root by default; maxMessage is the most a message may be. Fields
	// so that tests can change them.
	allow      func(net.Conn) bool
	maxMessage int64
}

// The server's limits. An environment holds every option a DHCP server sent, so a message
// can be large, but not without end. The hook waits 5 s for its answer, so a message that arrives
// before the handlers are ready is held, up to maxBacklog of them.
const (
	maxMessage = 8 << 20
	maxBacklog = 256
)

// NewServer returns a server with no handlers yet.
func NewServer(log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{handlers: map[string]Handler{}, log: log, allow: peerIsRoot, maxMessage: maxMessage}
}

// Handle registers what takes one kind.
func (s *Server) Handle(kind string, h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[kind] = h
}

// Listen opens the socket, readable and writable by root alone, and starts taking connections. What
// they say is held until Serve is called, which is when the handlers are all registered.
func (s *Server) Listen(path string) error {
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return err
	}
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	s.ln = ln
	go s.accept(ln)
	return nil
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}

// accept takes connections until the listener is closed.
func (s *Server) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("hook socket", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.serve(c)
	}
}

// Serve says the handlers are registered: what arrived before is delivered, in order, and from now
// on a message is delivered as it comes. It returns when ctx ends, closing the socket.
func (s *Server) Serve(ctx context.Context) {
	if s.ln == nil {
		return
	}
	// Ready is set only once the backlog is empty, so a message that arrives meanwhile queues behind it.
	for {
		s.mu.Lock()
		queued := s.backlog
		s.backlog = nil
		if len(queued) == 0 {
			s.ready = true
			s.mu.Unlock()
			break
		}
		s.mu.Unlock()
		for _, m := range queued {
			s.deliver(m)
		}
	}
	<-ctx.Done()
	s.ln.Close()
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if !s.allow(c) {
		s.log.Warn("hook from a process that isn't root, ignored")
		return
	}
	var m Message
	if err := json.NewDecoder(io.LimitReader(c, s.maxMessage)).Decode(&m); err != nil {
		s.log.Warn("hook message", "error", err, "limit", s.maxMessage)
		return
	}
	s.mu.Lock()
	if !s.ready {
		if len(s.backlog) >= maxBacklog {
			s.mu.Unlock()
			s.log.Warn("hook before the core is ready, and too many are waiting: dropped", "kind", m.Kind, "owner", m.Owner)
			return
		}
		s.backlog = append(s.backlog, m)
		s.mu.Unlock()
		fmt.Fprintln(c, "ok")
		return
	}
	s.mu.Unlock()
	if !s.deliver(m) {
		fmt.Fprintln(c, "failed")
		return
	}
	fmt.Fprintln(c, "ok")
}

// Deliver hands a message to its handler, as if it came over the socket. Tests use it.
func (s *Server) Deliver(m Message) { s.deliver(m) }

// deliver runs the handler for a message and says whether it finished: a handler that panics on what
// a network sent is logged and contained, and doesn't take the core with it.
func (s *Server) deliver(m Message) (ok bool) {
	s.mu.Lock()
	h := s.handlers[m.Kind]
	if h == nil {
		s.Unknown++
	}
	s.mu.Unlock()
	if h == nil {
		s.log.Warn("hook of a kind nothing takes", "kind", m.Kind)
		return true
	}
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("hook handler panicked, message dropped", "kind", m.Kind, "owner", m.Owner, "panic", fmt.Sprint(p))
			ok = false
		}
	}()
	h(m)
	return true
}
