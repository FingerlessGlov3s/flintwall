package apisock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/commit"
)

// serveEvents is the addon's event connection, a WebSocket: the state of each event its manifest
// lists (or the subset it names in ?events=), then changes, and the core's calls. It sends
// {"type":"resync"} when it sees a gap in the sequence, and {"type":"reply"} to each call.
func (s *Server) serveEvents(sk *sock, w http.ResponseWriter, r *http.Request) {
	want := sk.m.Capabilities.Events
	if q := r.URL.Query().Get("events"); q != "" {
		want = nil
		for _, ev := range strings.Split(q, ",") {
			if !slices.Contains(sk.m.Capabilities.Events, ev) {
				http.Error(w, fmt.Sprintf("event %q isn't in this addon's manifest", ev), http.StatusForbidden)
				return
			}
			want = append(want, ev)
		}
	}
	// The socket is the addon's alone, checked by uid before a byte was read, so there's no origin
	// to check.
	srv := websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: func(ws *websocket.Conn) {
		ws.PayloadType = websocket.TextFrame
		// A frame from the addon is at most maxFrame, not the library's 32 MiB (S-4).
		ws.MaxPayloadBytes = maxFrame
		c := &liveConn{ws: ws}
		sk.liveMu.Lock()
		old := sk.live
		sk.live = c
		sk.liveMu.Unlock()
		if old != nil {
			old.ws.Close()
		}
		defer func() {
			sk.liveMu.Lock()
			if sk.live == c {
				sk.live = nil
			}
			sk.liveMu.Unlock()
			c.calls.Close()
			ws.Close()
		}()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		var st *events.Stream
		if s.Events != nil && len(want) > 0 {
			st = s.Events.Open(sk.name, want)
			defer st.Close()
			go func() {
				st.Run(ctx, c.send)
				cancel()
			}()
		}
		for {
			var m events.Message
			if err := websocket.JSON.Receive(ws, &m); err != nil {
				return
			}
			// A reply answers a call the core made, so the core's own pace bounds them. Anything else the
			// addon sends costs the core work, and spends from the bucket its calls do.
			if m.Type != "reply" {
				if err := s.e.AddonCallRate(sk.m.Owner(), "any"); err != nil {
					c.send(events.Message{Type: "error", Error: err.Error()})
					continue
				}
			}
			switch m.Type {
			case "reply":
				c.calls.Reply(m)
			case "resync":
				if st != nil {
					st.Resync()
				}
			default:
				c.send(events.Message{Type: "error", Error: "unknown message type " + m.Type})
			}
		}
	}}
	srv.ServeHTTP(w, r)
}

// ErrNotConnected is a call to an addon with no event connection.
var ErrNotConnected = errors.New("the addon isn't connected for calls")

// Call sends a call to an addon and waits for its reply, until ctx ends.
func (s *Server) Call(ctx context.Context, name, call string, args any) (events.Message, error) {
	s.mu.Lock()
	sk := s.socks[name]
	s.mu.Unlock()
	if sk == nil {
		return events.Message{}, ErrNotConnected
	}
	sk.liveMu.Lock()
	c := sk.live
	sk.liveMu.Unlock()
	if c == nil {
		return events.Message{}, ErrNotConnected
	}
	b, err := json.Marshal(args)
	if err != nil {
		return events.Message{}, err
	}
	id, ch, err := c.calls.Start()
	if err != nil {
		return events.Message{}, err
	}
	defer c.calls.Done(id)
	if err := c.send(events.Message{Type: "call", ID: id, Call: call, Args: b}); err != nil {
		return events.Message{}, err
	}
	select {
	case m := <-ch:
		if m.Type == "closed" {
			return m, errors.New(m.Error)
		}
		return m, nil
	case <-ctx.Done():
		return events.Message{}, fmt.Errorf("no answer from %s: %w", name, ctx.Err())
	}
}

// Validate asks an addon about a commit touching its objects, waiting at most timeout. No answer,
// or no connection, is a refusal with the reason (the validate-timeout setting's help).
func (s *Server) Validate(ctx context.Context, name string, timeout time.Duration, args events.ValidateArgs) ([]events.Problem, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	m, err := s.Call(ctx, name, "validate", args)
	if err != nil {
		return nil, err
	}
	if m.OK {
		return nil, nil
	}
	if len(m.Problems) == 0 {
		msg := m.Error
		if msg == "" {
			msg = "refused, with no reason given"
		}
		return []events.Problem{{Message: msg}}, nil
	}
	// Each carried into the commit's output, so held to a count and a length (S-4).
	out := m.Problems[:min(len(m.Problems), maxProblems)]
	for i := range out {
		out[i].Message = truncate(out[i].Message, 1024)
		out[i].Path, out[i].ID, out[i].Field = truncate(out[i].Path, 256), truncate(out[i].ID, 128), truncate(out[i].Field, 128)
	}
	return out, nil
}

// Limits on what an addon sends over its event connection.
const (
	maxFrame    = 1 << 20
	maxProblems = 64
)

// Action runs an action button of the addon's on the addon.
func (s *Server) Action(ctx context.Context, name string, args events.ActionArgs) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m, err := s.Call(ctx, name, "action", args)
	if err != nil {
		return nil, err
	}
	if !m.OK {
		if m.Error == "" {
			m.Error = "the addon refused, with no reason given"
		}
		return nil, errors.New(m.Error)
	}
	out := map[string]any{}
	if len(m.Result) > 0 {
		if err := json.Unmarshal(m.Result, &out); err != nil {
			return nil, fmt.Errorf("the addon's answer: %w", err)
		}
	}
	return out, nil
}

// serveSecret gives an addon a secret of its own: a secret field of its own objects, or one it set
// in the managed layer, such as a generated key. Never anyone else's, and only to its own socket
// (07-addons.md, Secrets).
func (s *Server) serveSecret(sk *sock, w http.ResponseWriter, r *http.Request) {
	if !sk.m.Capabilities.Secrets {
		http.Error(w, "this addon's manifest doesn't ask for its secrets", http.StatusForbidden)
		return
	}
	if !s.rate(sk, w, "secret") {
		return
	}
	q := r.URL.Query()
	plain, err := s.e.AddonSecret(sk.m.Owner(), q.Get("path"), q.Get("row"), q.Get("field"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]string{"value": string(plain)})
}

// check is the engine's AddonChecker: a commit's changes to an addon's objects, sent to it.
func (s *Server) check(ctx context.Context, name string, timeout time.Duration, changes []commit.AddonChange, rows map[string][]map[string]any) ([]commit.AddonProblem, error) {
	if s.Running != nil && !s.Running(name) {
		return nil, commit.ErrAddonNotRunning
	}
	args := events.ValidateArgs{Rows: rows}
	for _, c := range changes {
		args.Changes = append(args.Changes, events.Change{Path: c.Path, ID: c.ID, Op: c.Op, Row: c.Row})
	}
	probs, err := s.Validate(ctx, name, timeout, args)
	if err != nil {
		return nil, err
	}
	out := make([]commit.AddonProblem, 0, len(probs))
	for _, p := range probs {
		out = append(out, commit.AddonProblem{Path: p.Path, ID: p.ID, Field: p.Field, Message: p.Message})
	}
	return out, nil
}
