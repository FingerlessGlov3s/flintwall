// Package events is an addon's event stream: the current state of everything it subscribed to
// first, then each change, every message with a sequence number. A gap the addon sees, or a
// reconnect, sends the state again, so an addon reacts to state and never needs every edge (audit:
// "Event delivery"). The same connection carries the core's calls to the addon, validate and
// action, each answered by id (audit: "Calls from the core to the addon").
//
// Changes are worked out by comparing snapshots of each source, taken when the core says something
// may have changed and on a timer, so a source is only ever asked for what's true now.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Message is one frame on the connection, either way.
type Message struct {
	// Type is state, change, call, reply, resync or error. closed is never sent: it's what a call
	// waiting gets when the connection goes.
	Type string `json:"type"`
	// Seq numbers state and change messages, from 1 on each connection with no gaps.
	Seq   uint64 `json:"seq,omitempty"`
	Event string `json:"event,omitempty"`
	// Items is a state message's every item, by key.
	Items map[string]json.RawMessage `json:"items,omitempty"`
	// Key, Value and Gone are a change: an item's new value, or that it's gone.
	Key   string          `json:"key,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
	Gone  bool            `json:"gone,omitempty"`
	// ID matches a call to its reply.
	ID   string          `json:"id,omitempty"`
	Call string          `json:"call,omitempty"` // validate or action
	Args json.RawMessage `json:"args,omitempty"`
	// A reply's answer: OK, or Error and the problems found.
	OK       bool            `json:"ok,omitempty"`
	Error    string          `json:"error,omitempty"`
	Problems []Problem       `json:"problems,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
}

// Problem is one thing an addon's validate found.
type Problem struct {
	Path    string `json:"path,omitempty"`
	ID      string `json:"id,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ValidateArgs is what a validate call carries: the addon's rows a commit changes, as they'd be,
// and the whole of its objects as they'd be after it. Secret fields carry only whether they're set.
type ValidateArgs struct {
	Changes []Change                    `json:"changes"`
	Rows    map[string][]map[string]any `json:"rows"`
}

// Change is one row a commit adds, updates or removes.
type Change struct {
	Path string         `json:"path"`
	ID   string         `json:"id"`
	Op   string         `json:"op"`
	Row  map[string]any `json:"row,omitempty"`
}

// ActionArgs is what an action call carries.
type ActionArgs struct {
	Path     string         `json:"path"`
	Action   string         `json:"action"`
	Selector string         `json:"selector,omitempty"`
	Row      map[string]any `json:"row,omitempty"`
	Args     map[string]any `json:"args,omitempty"`
}

// Source gives an event's state now, as items by key, for one addon: the same source can scope
// what it gives to the addon asking, as managed.release does. A failed read keeps the last state.
type Source func(ctx context.Context, addon string) (map[string]any, error)

// Hub holds the sources and the open streams.
type Hub struct {
	mu      sync.Mutex
	sources map[string]Source
	streams map[*Stream]struct{}
	// Interval is how often every stream looks again with nothing poked, for sources the core
	// isn't told about, such as interface status. Zero is 5 seconds.
	Interval time.Duration
	// MinGap is the least time between two passes a poke or a resync makes. Zero is a second.
	MinGap time.Duration
}

// NewHub makes a hub.
func NewHub() *Hub { return &Hub{sources: map[string]Source{}, streams: map[*Stream]struct{}{}} }

// Source sets an event's source.
func (h *Hub) Source(event string, s Source) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sources[event] = s
}

// Poke says something may have changed, so every stream looks again.
func (h *Hub) Poke() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.streams {
		s.Poke()
	}
}

// Stream is one connection's subscription.
type Stream struct {
	h      *Hub
	addon  string
	events []string
	seq    uint64
	last   map[string]map[string][]byte
	// unsent are events whose first state waits for a source that read.
	unsent map[string]bool
	poke   chan struct{}
	resync chan struct{}
}

// Open starts a stream for an addon, for the events given, which the caller has checked against
// its manifest.
func (h *Hub) Open(addon string, events []string) *Stream {
	s := &Stream{h: h, addon: addon, events: slices.Clone(events), poke: make(chan struct{}, 1), resync: make(chan struct{}, 1)}
	slices.Sort(s.events)
	h.mu.Lock()
	h.streams[s] = struct{}{}
	h.mu.Unlock()
	return s
}

// Close ends it.
func (s *Stream) Close() {
	s.h.mu.Lock()
	delete(s.h.streams, s)
	s.h.mu.Unlock()
}

// Poke makes it look again.
func (s *Stream) Poke() {
	select {
	case s.poke <- struct{}{}:
	default:
	}
}

// Resync sends the state again, as an addon asks when it saw a gap.
func (s *Stream) Resync() {
	select {
	case s.resync <- struct{}{}:
	default:
	}
}

func (s *Stream) source(event string) Source {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	return s.h.sources[event]
}

func (s *Stream) snapshot(ctx context.Context, event string) (map[string][]byte, bool) {
	src := s.source(event)
	if src == nil {
		// An event the box doesn't produce yet: its state is empty, which is true.
		return map[string][]byte{}, true
	}
	items, err := src(ctx, s.addon)
	if err != nil {
		return nil, false
	}
	out := make(map[string][]byte, len(items))
	for k, v := range items {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, false
		}
		out[k] = b
	}
	return out, true
}

// State sends every subscribed event's state.
func (s *Stream) state(ctx context.Context, send func(Message) error) error {
	prev := s.last
	s.last = map[string]map[string][]byte{}
	for _, ev := range s.events {
		snap, ok := s.snapshot(ctx, ev)
		if !ok {
			// A failed read is not "nothing there": an addon told so ends everything it held for the
			// event. Send the last state the stream knew, else nothing until a read works.
			old, had := prev[ev]
			if !had {
				if s.unsent == nil {
					s.unsent = map[string]bool{}
				}
				s.unsent[ev] = true
				continue
			}
			snap = old
		}
		delete(s.unsent, ev)
		s.last[ev] = snap
		items := make(map[string]json.RawMessage, len(snap))
		for k, v := range snap {
			items[k] = v
		}
		s.seq++
		if err := send(Message{Type: "state", Seq: s.seq, Event: ev, Items: items}); err != nil {
			return err
		}
	}
	return nil
}

// changes sends what changed since the last look.
func (s *Stream) changes(ctx context.Context, send func(Message) error) error {
	for _, ev := range s.events {
		snap, ok := s.snapshot(ctx, ev)
		if !ok {
			continue
		}
		if s.unsent[ev] {
			// Its first state was held back for a failed read: it goes out now, whole.
			delete(s.unsent, ev)
			s.last[ev] = snap
			items := make(map[string]json.RawMessage, len(snap))
			for k, v := range snap {
				items[k] = v
			}
			s.seq++
			if err := send(Message{Type: "state", Seq: s.seq, Event: ev, Items: items}); err != nil {
				return err
			}
			continue
		}
		old := s.last[ev]
		var keys []string
		for k := range snap {
			keys = append(keys, k)
		}
		for k := range old {
			if _, ok := snap[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			nv, now := snap[k]
			ov, was := old[k]
			switch {
			case now && (!was || !bytes.Equal(nv, ov)):
				s.seq++
				if err := send(Message{Type: "change", Seq: s.seq, Event: ev, Key: k, Value: nv}); err != nil {
					return err
				}
			case !now && was:
				s.seq++
				if err := send(Message{Type: "change", Seq: s.seq, Event: ev, Key: k, Gone: true}); err != nil {
					return err
				}
			}
		}
		s.last[ev] = snap
	}
	return nil
}

// Run sends the state, then changes, until ctx ends or send fails. A poke or a resync is acted on
// at most once in MinGap: each pass reads every source whole, so a storm of commits, an addon's own
// writes among them, or an addon asking for a resync in a loop, cannot keep the core reading
// back to back. What came in during the wait is read by the pass that follows it.
func (s *Stream) Run(ctx context.Context, send func(Message) error) error {
	if err := s.state(ctx, send); err != nil {
		return err
	}
	every := s.h.Interval
	if every <= 0 {
		every = 5 * time.Second
	}
	gap := s.h.MinGap
	if gap <= 0 {
		gap = time.Second
	}
	last := time.Now()
	// pace waits out what is left of the gap since the last pass.
	pace := func() error {
		if wait := gap - time.Since(last); wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		return nil
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.resync:
			if err := pace(); err != nil {
				return err
			}
			err := s.state(ctx, send)
			last = time.Now()
			if err != nil {
				return err
			}
		case <-s.poke:
			if err := pace(); err != nil {
				return err
			}
			err := s.changes(ctx, send)
			last = time.Now()
			if err != nil {
				return err
			}
		case <-t.C:
			err := s.changes(ctx, send)
			last = time.Now()
			if err != nil {
				return err
			}
		}
	}
}

// Calls matches the core's calls to their replies on one connection.
type Calls struct {
	mu      sync.Mutex
	next    uint64
	pending map[string]chan Message
	closed  bool
}

// Start registers a call and returns its id and where the reply comes.
func (c *Calls) Start() (string, chan Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", nil, fmt.Errorf("the addon's connection closed")
	}
	if c.pending == nil {
		c.pending = map[string]chan Message{}
	}
	c.next++
	id := fmt.Sprintf("c%d", c.next)
	ch := make(chan Message, 1)
	c.pending[id] = ch
	return id, ch, nil
}

// Done drops a call that won't be answered, such as one past its deadline.
func (c *Calls) Done(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, id)
}

// Reply hands a reply to its call. A reply to no call, or a late one, is dropped.
func (c *Calls) Reply(m Message) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.pending[m.ID]
	if !ok {
		return false
	}
	delete(c.pending, m.ID)
	ch <- m
	return true
}

// Close fails every call waiting, as the connection went.
func (c *Calls) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for id, ch := range c.pending {
		ch <- Message{Type: "closed", ID: id, Error: "the addon's connection closed"}
		delete(c.pending, id)
	}
}

// Board holds items a producer sets, such as a trigger's addon-event, as a source: per addon, so
// one addon never sees what was meant for another.
type Board struct {
	mu    sync.Mutex
	items map[string]map[string]any
}

// Set puts an item on an addon's board, replacing any with that key.
func (b *Board) Set(addon, key string, v any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.items == nil {
		b.items = map[string]map[string]any{}
	}
	if b.items[addon] == nil {
		b.items[addon] = map[string]any{}
	}
	b.items[addon][key] = v
}

// Delete takes an item off.
func (b *Board) Delete(addon, key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.items[addon], key)
}

// Source reads the board.
func (b *Board) Source(_ context.Context, addon string) (map[string]any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]any{}
	for k, v := range b.items[addon] {
		out[k] = v
	}
	return out, nil
}
