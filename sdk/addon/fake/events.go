package fake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/sdk/addon"
)

// evConn is the addon's event connection to the fake.
type evConn struct {
	ws      *websocket.Conn
	wmu     sync.Mutex
	seq     uint64
	events  []string
	pending map[string]chan addon.Message
	next    int
	// Resyncs counts the addon asking for the state again.
	resyncs int
}

func (c *evConn) send(m addon.Message) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return websocket.JSON.Send(c.ws, m)
}

// SetEvent sets an item of an event's state, and sends the change to a connected addon.
func (s *Server) SetEvent(event, key string, value any) {
	b, _ := json.Marshal(value)
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if s.events[event] == nil {
		s.events[event] = map[string]json.RawMessage{}
	}
	s.events[event][key] = b
	s.changeLocked(addon.Message{Type: "change", Event: event, Key: key, Value: b})
}

// DropEvent takes an item away, and sends that.
func (s *Server) DropEvent(event, key string) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	delete(s.events[event], key)
	s.changeLocked(addon.Message{Type: "change", Event: event, Key: key, Gone: true})
}

// Gap makes the next change skip a sequence number, as a lost message would, so an addon's tests
// see the SDK ask for the state again.
func (s *Server) Gap() {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	s.gap = true
}

// Resyncs is how many times the addon asked for the state again.
func (s *Server) Resyncs() int {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if s.conn == nil {
		return 0
	}
	return s.conn.resyncs
}

// Connected reports whether the addon holds its event connection.
func (s *Server) Connected() bool {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	return s.conn != nil
}

func (s *Server) changeLocked(m addon.Message) {
	c := s.conn
	if c == nil || !slices.Contains(c.events, m.Event) {
		return
	}
	if s.gap {
		c.seq++
		s.gap = false
	}
	c.seq++
	m.Seq = c.seq
	c.send(m)
}

func (s *Server) stateLocked(c *evConn) {
	for _, ev := range c.events {
		c.seq++
		items := map[string]json.RawMessage{}
		for k, v := range s.events[ev] {
			items[k] = v
		}
		c.send(addon.Message{Type: "state", Seq: c.seq, Event: ev, Items: items})
	}
}

// Validate sends the connected addon a validate call, as a commit to its objects would.
func (s *Server) Validate(ctx context.Context, req addon.ValidateRequest) ([]addon.ValidateProblem, error) {
	m, err := s.call(ctx, "validate", req)
	if err != nil {
		return nil, err
	}
	if !m.OK && len(m.Problems) == 0 {
		return []addon.ValidateProblem{{Message: m.Error}}, nil
	}
	return m.Problems, nil
}

// Action presses an action button.
func (s *Server) Action(ctx context.Context, req addon.ActionRequest) (map[string]any, error) {
	m, err := s.call(ctx, "action", req)
	if err != nil {
		return nil, err
	}
	if !m.OK {
		return nil, errors.New(m.Error)
	}
	out := map[string]any{}
	json.Unmarshal(m.Result, &out)
	return out, nil
}

func (s *Server) call(ctx context.Context, call string, args any) (addon.Message, error) {
	b, err := json.Marshal(args)
	if err != nil {
		return addon.Message{}, err
	}
	s.evMu.Lock()
	c := s.conn
	if c == nil {
		s.evMu.Unlock()
		return addon.Message{}, errors.New("the addon isn't connected")
	}
	c.next++
	id := fmt.Sprintf("c%d", c.next)
	ch := make(chan addon.Message, 1)
	c.pending[id] = ch
	s.evMu.Unlock()
	if err := c.send(addon.Message{Type: "call", ID: id, Call: call, Args: b}); err != nil {
		return addon.Message{}, err
	}
	select {
	case m := <-ch:
		return m, nil
	case <-ctx.Done():
		return addon.Message{}, ctx.Err()
	}
}

func (s *Server) serveEvents(w http.ResponseWriter, r *http.Request) {
	srv := websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: func(ws *websocket.Conn) {
		c := &evConn{ws: ws, pending: map[string]chan addon.Message{}}
		s.evMu.Lock()
		for ev := range s.events {
			c.events = append(c.events, ev)
		}
		if q := r.URL.Query().Get("events"); q != "" {
			c.events = nil
			for _, ev := range splitComma(q) {
				c.events = append(c.events, ev)
			}
		}
		slices.Sort(c.events)
		s.conn = c
		s.stateLocked(c)
		s.evMu.Unlock()
		defer func() {
			s.evMu.Lock()
			if s.conn == c {
				s.conn = nil
			}
			s.evMu.Unlock()
		}()
		for {
			var m addon.Message
			if err := websocket.JSON.Receive(ws, &m); err != nil {
				return
			}
			s.evMu.Lock()
			switch m.Type {
			case "resync":
				c.resyncs++
				s.stateLocked(c)
			case "reply":
				if ch, ok := c.pending[m.ID]; ok {
					delete(c.pending, m.ID)
					ch <- m
				}
			}
			s.evMu.Unlock()
		}
	}}
	srv.ServeHTTP(w, r)
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// DropConnection closes the addon's event connection from the box's end, as a restarting core does,
// so an addon's tests see it reconnect.
func (s *Server) DropConnection() {
	s.evMu.Lock()
	c := s.conn
	s.evMu.Unlock()
	if c != nil {
		c.ws.Close()
	}
}
