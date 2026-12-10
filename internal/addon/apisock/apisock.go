// Package apisock serves each addon its own API socket. Who's on the other end is the kernel's
// word, from SO_PEERCRED: a connection from any uid but the addon's is closed before a byte is
// read, so there's no token to leak or pass on (audit: "Identity on the API"). Behind it is the
// same REST API as everything else, as the addon: it reads what its manifest's read scopes allow,
// writes only managed state, and can't commit. Beside it are ready, status and log (stage 9 of the
// M9 plan).
package apisock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
)

// Hooks are what an addon tells the supervisor.
type Hooks interface {
	Ready(name string)
	Report(name, status string, failed bool)
	// RowStatus is the addon's status of a row of its own objects, such as a tunnel's server.
	RowStatus(name, path, id string, status map[string]any)
}

// Server is every addon's socket.
type Server struct {
	api http.Handler
	e   *commit.Engine
	// Events is where an addon's event stream comes from. Nil serves none.
	Events *events.Hub
	hooks  Hooks
	dir    string
	log    *slog.Logger
	// PeerUID reads a connection's peer uid. The real one is SO_PEERCRED; tests replace it.
	PeerUID func(net.Conn) (int, error)
	// Chown gives the socket to its addon's group. Nil on systems without ownership.
	Chown func(path string, gid int) error
	// Webhooks is where an addon's notify goes (A-717). Nil refuses it. Now is the clock, time.Now
	// unless set.
	Webhooks Webhooks
	Now      func() time.Time
	// Running says whether an addon's process is up and ready, from the supervisor. One that isn't
	// isn't asked about a commit (commit.ErrAddonNotRunning). Nil takes every addon as running.
	Running func(name string) bool

	mu    sync.Mutex
	socks map[string]*sock
}

type sock struct {
	name string
	uid  int
	m    *manifest.Manifest
	srv  *http.Server
	l    net.Listener

	// live is the addon's event connection, which the core's calls go over. One at a time: a new
	// one replaces the old.
	liveMu sync.Mutex
	live   *liveConn
}

// liveConn is one event connection: its writes in turn, and its calls waiting.
type liveConn struct {
	ws    *websocket.Conn
	wmu   sync.Mutex
	calls events.Calls
}

func (c *liveConn) send(m events.Message) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return websocket.JSON.Send(c.ws, m)
}

type ctxKey struct{}

// New makes the server. dir holds the sockets, such as /run/flintwall/addon.
func New(e *commit.Engine, hooks Hooks, dir string, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{e: e, hooks: hooks, dir: dir, log: log, socks: map[string]*sock{}, PeerUID: peerUID, Chown: chown}
	a, err := api.New(e, s.identify, log)
	if err != nil {
		return nil, err
	}
	s.api = a.Handler()
	e.SetAddonChecker(s.check)
	e.SetAddonActor(func(ctx context.Context, name, path, action, selector string, row, args map[string]any) (map[string]any, error) {
		return s.Action(ctx, name, events.ActionArgs{Path: path, Action: action, Selector: selector, Row: row, Args: args})
	})
	return s, nil
}

// Actor is who an addon is to the engine: its owner name, read within its scopes, no commit.
func Actor(m *manifest.Manifest) commit.Actor {
	return commit.Actor{User: m.Owner(), Via: "addon", Owner: m.Owner(), Perms: map[commit.Perm]bool{commit.PermRead: true},
		Allow: func(path, verb string) bool { return verb == string(commit.PermRead) && m.CanRead(path) }}
}

func (s *Server) identify(r *http.Request) (commit.Actor, error) {
	sk, _ := r.Context().Value(ctxKey{}).(*sock)
	if sk == nil {
		return commit.Actor{}, errors.New("not an addon socket")
	}
	return Actor(sk.m), nil
}

// Socket makes and serves an addon's socket, replacing any it had, and returns its path.
func (s *Server) Socket(name string, uid int, m *manifest.Manifest) (string, error) {
	s.Close(name)
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(s.dir, name+".sock")
	os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return "", err
	}
	if s.Chown != nil {
		if err := s.Chown(p, uid); err != nil {
			l.Close()
			return "", err
		}
	}
	sk := &sock{name: name, uid: uid, m: m, l: l}
	// Bounded on the addon's behalf: its headers, an idle keep-alive, and how
	// many connections it holds at once, so a slow or idle connection costs the core no more than
	// maxConns goroutines and descriptors. No read or write timeout, which would cut the event
	// connection and a watch.
	sk.srv = &http.Server{Handler: s.handler(sk), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, ctxKey{}, sk) }}
	s.mu.Lock()
	s.socks[name] = sk
	s.mu.Unlock()
	go sk.srv.Serve(&checked{Listener: l, uid: uid, peer: s.PeerUID, log: s.log, name: name, slots: make(chan struct{}, maxConns)})
	return p, nil
}

// Close stops an addon's socket.
func (s *Server) Close(name string) {
	s.mu.Lock()
	sk := s.socks[name]
	delete(s.socks, name)
	s.mu.Unlock()
	if sk != nil {
		sk.srv.Close()
		// The event connection was taken over from the server, which doesn't close it.
		sk.liveMu.Lock()
		if sk.live != nil {
			sk.live.ws.Close()
		}
		sk.liveMu.Unlock()
	}
}

// maxConns is how many connections an addon holds to its socket at once. Another waits in the
// kernel's backlog until one closes.
const maxConns = 32

// MaxBody is the largest /rest/ body an addon may send: one row is far smaller, and the API's own
// limit is set for an operator's whole-config import.
const MaxBody = 256 << 10

// checked accepts only the addon's own uid, and at most maxConns of its connections at once.
type checked struct {
	net.Listener
	uid   int
	peer  func(net.Conn) (int, error)
	log   *slog.Logger
	name  string
	slots chan struct{}
}

func (c *checked) Accept() (net.Conn, error) {
	for {
		if c.slots != nil {
			c.slots <- struct{}{}
		}
		conn, err := c.Listener.Accept()
		if err != nil {
			c.free()
			return nil, err
		}
		uid, err := c.peer(conn)
		if err == nil && uid == c.uid {
			return &slotConn{Conn: conn, free: c.free}, nil
		}
		c.log.Warn("a connection to an addon's socket from another user was closed", "addon", c.name, "uid", uid, "error", err)
		conn.Close()
		c.free()
	}
}

func (c *checked) free() {
	if c.slots != nil {
		<-c.slots
	}
}

// slotConn gives its slot back once, when it's closed.
type slotConn struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.free)
	return err
}

func (s *Server) handler(sk *sock) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Calls that do the core's work outside the addon's own limits spend from one bucket (the
		// others spend from their own).
		if strings.HasPrefix(r.URL.Path, "/rest/") || r.URL.Path == "/addon/events" || r.URL.Path == "/addon/status" ||
			r.URL.Path == "/addon/row-status" || r.URL.Path == "/addon/ready" || r.URL.Path == "/addon/published" || r.URL.Path == "/addon/notify" {
			if !s.rate(sk, w, "any") {
				return
			}
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/rest/"):
			// What says who a request is, or which session, comes from the socket and not from the
			// addon: the other two fronts remove these before the handler too. A body's size
			// is held to what a row needs, before the API reads it.
			r.Header.Del(api.HeaderVia)
			r.Header.Del(api.HeaderSession)
			if r.ContentLength > MaxBody {
				http.Error(w, "a request body from an addon is at most 256 KiB", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
			s.api.ServeHTTP(w, r)
		case r.URL.Path == "/addon/events" && r.Method == http.MethodGet:
			s.serveEvents(sk, w, r)
		case r.URL.Path == "/addon/secret" && r.Method == http.MethodGet:
			s.serveSecret(sk, w, r)
		case r.URL.Path == "/addon/published" && r.Method == http.MethodGet:
			s.servePublished(sk, w, r)
		case r.URL.Path == "/addon/notify" && r.Method == http.MethodPost:
			s.serveNotify(sk, w, r)
		case r.URL.Path == "/addon/set-ports" && r.Method == http.MethodPost:
			s.serveSetPorts(sk, w, r)
		case r.URL.Path == "/addon/ready" && r.Method == http.MethodPost:
			s.hooks.Ready(sk.name)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/addon/status" && r.Method == http.MethodPost:
			var body struct {
				Status string `json:"status"`
				Failed bool   `json:"failed"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
				http.Error(w, "status: {\"status\": \"...\", \"failed\": false}", http.StatusBadRequest)
				return
			}
			s.hooks.Report(sk.name, truncate(body.Status, 1024), body.Failed)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/addon/row-status" && r.Method == http.MethodPost:
			var body struct {
				Path   string         `json:"path"`
				Row    string         `json:"row"`
				Status map[string]any `json:"status"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil || body.Row == "" {
				http.Error(w, "row-status: {\"path\": \"/addon/<name>/...\", \"row\": \"<id>\", \"status\": {...}}", http.StatusBadRequest)
				return
			}
			// Only its own objects: a core row's status is the core's.
			own := "/addon/" + sk.name
			if body.Path != own && !strings.HasPrefix(body.Path, own+"/") {
				http.Error(w, "row-status: only the addon's own objects, under "+own, http.StatusForbidden)
				return
			}
			// And only a row that exists, so status isn't kept for made-up ids (S-4).
			id, ok := s.e.AddonRowID(body.Path, body.Row)
			if !ok {
				http.Error(w, "row-status: no row "+body.Row+" at "+body.Path, http.StatusNotFound)
				return
			}
			s.hooks.RowStatus(sk.name, body.Path, id, body.Status)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/addon/log" && r.Method == http.MethodPost:
			var body struct {
				Level   string `json:"level"`
				Message string `json:"message"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
				http.Error(w, "log: {\"level\": \"info\", \"message\": \"...\"}", http.StatusBadRequest)
				return
			}
			if !s.rate(sk, w, "log") {
				return
			}
			// warn at most: an addon's error isn't the box's (S-10). It's still marked as the addon's.
			level, ok := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "warning": slog.LevelWarn, "error": slog.LevelWarn}[body.Level]
			if !ok {
				http.Error(w, "log: level is debug, info, warn or error", http.StatusBadRequest)
				return
			}
			s.log.Log(r.Context(), level, truncate(body.Message, 4096), "topic", "addon", "object", "addon:"+sk.name, "addon", sk.name)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, fmt.Sprintf("no such path: %s", r.URL.Path), http.StatusNotFound)
		}
	})
}

// rate spends a token of the addon's for a call, answering 429 when it's over its rate.
func (s *Server) rate(sk *sock, w http.ResponseWriter, call string) bool {
	if err := s.e.AddonCallRate(sk.m.Owner(), call); err != nil {
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return false
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
