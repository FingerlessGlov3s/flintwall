package addon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"golang.org/x/net/websocket"
)

// Message is one frame on the event connection. Addons using Watch never see one.
type Message struct {
	Type     string                     `json:"type"`
	Seq      uint64                     `json:"seq,omitempty"`
	Event    string                     `json:"event,omitempty"`
	Items    map[string]json.RawMessage `json:"items,omitempty"`
	Key      string                     `json:"key,omitempty"`
	Value    json.RawMessage            `json:"value,omitempty"`
	Gone     bool                       `json:"gone,omitempty"`
	ID       string                     `json:"id,omitempty"`
	Call     string                     `json:"call,omitempty"`
	Args     json.RawMessage            `json:"args,omitempty"`
	OK       bool                       `json:"ok,omitempty"`
	Error    string                     `json:"error,omitempty"`
	Problems []ValidateProblem          `json:"problems,omitempty"`
	Result   json.RawMessage            `json:"result,omitempty"`
}

// ValidateProblem is one thing an addon finds wrong with a commit to its objects.
type ValidateProblem struct {
	Path    string `json:"path,omitempty"`
	ID      string `json:"id,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ValidateRequest is a commit to the addon's objects, as they'd be: the rows it changes, and every
// row of its objects after it. A secret field shows only {"set": true|false}.
type ValidateRequest struct {
	Changes []RowChange                 `json:"changes"`
	Rows    map[string][]map[string]any `json:"rows"`
}

// RowChange is one row a commit adds, updates or removes.
type RowChange struct {
	Path string         `json:"path"`
	ID   string         `json:"id"`
	Op   string         `json:"op"`
	Row  map[string]any `json:"row,omitempty"`
}

// ActionRequest is an action button pressed on one of the addon's objects.
type ActionRequest struct {
	Path     string         `json:"path"`
	Action   string         `json:"action"`
	Selector string         `json:"selector,omitempty"`
	Row      map[string]any `json:"row,omitempty"`
	Args     map[string]any `json:"args,omitempty"`
}

// Handler is what an addon does with its event connection.
type Handler struct {
	// Update is called with an event's whole state, by key, each time any of it changes. The SDK
	// keeps the state, asks again after a gap, and starts from the state on each connect, so an
	// addon reacts to what's true and never needs to have seen every change.
	Update func(event string, state map[string]json.RawMessage)
	// Validate checks a commit to the addon's objects. Nil accepts every commit. It must answer
	// within the addon's validate-timeout, or the commit is refused.
	Validate func(ctx context.Context, req ValidateRequest) []ValidateProblem
	// Action runs an action button. Nil refuses them.
	Action func(ctx context.Context, req ActionRequest) (map[string]any, error)
	// Resynced, when set, is told each time a gap made the SDK ask for the state again.
	Resynced func()
}

// Watch holds the event connection until ctx ends or the connection drops, which it returns.
// events names a subset of the manifest's, or nil for all of them. Call it again to reconnect:
// the state comes first again.
func (c *Client) Watch(ctx context.Context, events []string, h Handler) error {
	if c.dial == nil {
		return errors.New("this client can't open an event connection")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	u := strings.Replace(c.base, "http", "ws", 1) + "/addon/events"
	if len(events) > 0 {
		u += "?events=" + url.QueryEscape(strings.Join(events, ","))
	}
	cfg, err := websocket.NewConfig(u, c.base)
	if err != nil {
		conn.Close()
		return err
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		conn.Close()
		return fmt.Errorf("the event connection: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { ws.Close() })
	defer stop()
	defer ws.Close()
	w := &watcher{ws: ws, h: h, state: map[string]map[string]json.RawMessage{}}
	for {
		var m Message
		if err := websocket.JSON.Receive(ws, &m); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if err := w.handle(ctx, m); err != nil {
			return err
		}
	}
}

type watcher struct {
	ws      *websocket.Conn
	wmu     sync.Mutex
	h       Handler
	seq     uint64
	waiting bool // a resync was asked for, so changes are ignored until the state comes
	state   map[string]map[string]json.RawMessage
}

func (w *watcher) send(m Message) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return websocket.JSON.Send(w.ws, m)
}

func (w *watcher) handle(ctx context.Context, m Message) error {
	switch m.Type {
	case "state", "change":
		inOrder := m.Seq == w.seq+1
		w.seq = m.Seq
		if !inOrder && !w.waiting {
			// Something was missed: what's kept can't be trusted, so ask for the state again.
			w.waiting = true
			if w.h.Resynced != nil {
				w.h.Resynced()
			}
			return w.send(Message{Type: "resync"})
		}
		if w.waiting && m.Type == "change" {
			return nil
		}
		if m.Type == "state" {
			w.waiting = false
			st := map[string]json.RawMessage{}
			for k, v := range m.Items {
				st[k] = v
			}
			w.state[m.Event] = st
		} else {
			st := w.state[m.Event]
			if st == nil {
				st = map[string]json.RawMessage{}
				w.state[m.Event] = st
			}
			if m.Gone {
				delete(st, m.Key)
			} else {
				st[m.Key] = m.Value
			}
		}
		if w.h.Update != nil {
			cp := make(map[string]json.RawMessage, len(w.state[m.Event]))
			for k, v := range w.state[m.Event] {
				cp[k] = v
			}
			w.h.Update(m.Event, cp)
		}
	case "call":
		go w.call(ctx, m)
	}
	return nil
}

func (w *watcher) call(ctx context.Context, m Message) {
	r := Message{Type: "reply", ID: m.ID}
	switch m.Call {
	case "validate":
		var req ValidateRequest
		if err := json.Unmarshal(m.Args, &req); err != nil {
			r.Error = "the addon couldn't read the request: " + err.Error()
			break
		}
		var probs []ValidateProblem
		if w.h.Validate != nil {
			probs = w.h.Validate(ctx, req)
		}
		r.OK, r.Problems = len(probs) == 0, probs
	case "action":
		var req ActionRequest
		if err := json.Unmarshal(m.Args, &req); err != nil {
			r.Error = "the addon couldn't read the request: " + err.Error()
			break
		}
		if w.h.Action == nil {
			r.Error = "this addon has no actions"
			break
		}
		out, err := w.h.Action(ctx, req)
		if err != nil {
			r.Error = err.Error()
			break
		}
		b, err := json.Marshal(out)
		if err != nil {
			r.Error = err.Error()
			break
		}
		r.OK, r.Result = true, b
	default:
		r.Error = "unknown call " + m.Call
	}
	w.send(r)
}

// Secret reads one of the addon's own secrets: a secret field of a row of its own objects, or one
// it set itself. Keep it in memory only.
func (c *Client) Secret(ctx context.Context, path, row, field string) (string, error) {
	var out struct {
		Value string `json:"value"`
	}
	q := url.Values{"path": {path}, "row": {row}, "field": {field}}
	if err := c.do(ctx, "GET", "/addon/secret?"+q.Encode(), nil, &out); err != nil {
		return "", err
	}
	return out.Value, nil
}
