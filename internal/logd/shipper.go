package logd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Shipper is how the core sends its own messages: Send never waits. They're held in a bounded queue
// and sent in batches; while logd isn't answering they wait there, and past its size the oldest go,
// counted, and the next batch begins with a line saying how many (A-431).
type Shipper struct {
	c   *Client
	max int

	mu sync.Mutex
	q  []Entry
	// base is the position of q[0] among everything ever sent to Send, and busy the end of what a
	// batch on its way holds: those can't be counted lost, as they may well arrive.
	base, busy uint64
	lost       uint64
	// refused is how many entries logd refused for what they hold, not yet said in a notice, and why
	// the last was.
	refused     uint64
	why         string
	refusedSaid time.Time
	sig         chan struct{}
	dropped     atomic.Uint64
	sent        atomic.Uint64
	up          atomic.Bool
}

// NewShipper holds up to max entries for c.
func NewShipper(c *Client, max int) *Shipper {
	return &Shipper{c: c, max: max, sig: make(chan struct{}, 1)}
}

// Send queues an entry.
func (s *Shipper) Send(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	s.mu.Lock()
	if len(s.q) >= s.max {
		if s.base >= s.busy {
			s.lost++
			s.dropped.Add(1)
		}
		s.q = s.q[1:]
		s.base++
	}
	s.q = append(s.q, e)
	s.mu.Unlock()
	signal(s.sig)
}

// Dropped is how many entries went because logd wasn't taking them.
func (s *Shipper) Dropped() uint64 { return s.dropped.Load() }

// Connected says whether the last batch got through.
func (s *Shipper) Connected() bool { return s.up.Load() }

// Run sends until ctx ends, then tries once more with what's left.
func (s *Shipper) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			s.flush(c)
			cancel()
			return
		case <-s.sig:
		case <-t.C:
		}
		s.flush(ctx)
	}
}

func (s *Shipper) flush(ctx context.Context) {
	for {
		s.mu.Lock()
		if len(s.q) == 0 {
			s.mu.Unlock()
			return
		}
		n := min(len(s.q), 500)
		// The queue's own entries, not a copy: Send only appends past them, or moves past them when
		// full, and neither changes them; only this goroutine clears them, once they're sent.
		batch := s.q[:n:n]
		lost, refused, why := s.lost, s.refused, s.why
		end := s.base + uint64(n)
		s.busy = end
		s.mu.Unlock()
		var notices []Entry
		if lost > 0 {
			notices = append(notices, Entry{Time: batch[0].Time, Topic: "logging", Severity: Warning, Program: "flintwalld", Event: "dropped",
				Message: fmt.Sprintf("logging: the core dropped %d messages while flintwall-logd wasn't taking them", lost),
				Fields:  Fields{{"dropped", itoa(lost)}, {"reason", "logd-unreachable"}}})
		}
		if refused > 0 {
			notices = append(notices, Entry{Time: batch[0].Time, Topic: "logging", Severity: Warning, Program: "flintwalld", Event: "dropped",
				Message: fmt.Sprintf("logging: the core dropped %d messages that flintwall-logd refused: %s", refused, why),
				Fields:  Fields{{"dropped", itoa(refused)}, {"reason", "logd-refused"}, {"error", why}}})
		}
		// The notices go first and alone: one logd can't take is dropped, not held for ever.
		var err error
		noticesGone := false
		if len(notices) > 0 {
			err = s.c.Submit(ctx, notices, false)
			if err != nil && !errors.Is(err, ErrUnreachable) {
				err = nil // logd refused the notices themselves: dropped, not sent for ever
			}
			noticesGone = err == nil
		}
		var done, bad int
		var badWhy string
		if err == nil {
			tries := maxSplitSubmits
			done, bad, badWhy, err = s.ship(ctx, batch, &tries)
		}
		say := false
		s.mu.Lock()
		if bad > 0 {
			// Entries logd refused for what they hold are not held for ever: counted, and said by the
			// next batch.
			s.refused += uint64(bad)
			s.why = badWhy
			s.dropped.Add(uint64(bad))
			if s.refusedSaid.IsZero() || time.Since(s.refusedSaid) > time.Second {
				s.refusedSaid = time.Now()
				say = true
			}
		}
		if noticesGone {
			s.lost -= lost
			s.refused -= min(s.refused, refused)
		}
		if err != nil {
			// What the queue lost of the batch meanwhile is lost after all. The part of it that
			// went is gone from the queue.
			if done > 0 {
				s.advance(uint64(done), end-uint64(n))
			}
			rest := uint64(n - done)
			if s.base > end-rest {
				gone := min(s.base, end) - (end - rest)
				s.lost += gone
				s.dropped.Add(gone)
			}
			s.busy = 0
			s.mu.Unlock()
			s.up.Store(false)
			if say {
				slog.Warn("flintwall-logd refused some of the core's messages, which are dropped", "count", bad, "error", badWhy)
			}
			return
		}
		s.up.Store(true)
		s.sent.Add(uint64(n - bad))
		s.advance(uint64(n), end-uint64(n))
		s.busy = 0
		s.mu.Unlock()
		if say {
			// outside the lock: the handler that logs this ships it
			slog.Warn("flintwall-logd refused some of the core's messages, which are dropped", "count", bad, "error", badWhy)
		}
	}
}

// maxSplitSubmits bounds the submits one batch costs while its bad entries are found: a batch with
// one is found in about 18; past it what is left is dropped with the reason.
const maxSplitSubmits = 64

// advance takes the first k entries of the batch that began at position from off the queue, as sent.
// The caller holds the lock.
func (s *Shipper) advance(k, from uint64) {
	to := from + k
	if to > s.base {
		if j := int(to - s.base); j >= len(s.q) {
			// All sent: the same space takes the next ones, from its start, rather than the queue
			// creeping along it and being made again each time it reaches the end.
			clear(s.q)
			s.q = s.q[:0]
		} else {
			clear(s.q[:j])
			s.q = s.q[j:]
		}
		s.base = to
	}
}

// ship submits a batch. A batch logd refuses for what it holds (or that can't be written as JSON) is
// halved until the entry at fault is found, so one bad entry costs one entry and not a batch, and not
// the queue behind it for ever. done is how many entries from the start were taken, sent or dropped,
// and bad how many of them were dropped, with logd's reason; err is set only when logd isn't
// answering, and then the rest is still to send.
func (s *Shipper) ship(ctx context.Context, batch []Entry, tries *int) (done, bad int, why string, err error) {
	*tries--
	err = s.c.Submit(ctx, batch, false)
	if err == nil {
		return len(batch), 0, "", nil
	}
	if errors.Is(err, ErrUnreachable) {
		return 0, 0, "", err
	}
	if len(batch) == 1 || *tries <= 0 {
		// or logd refuses everything (a sender it won't serve), which halving would only repeat
		return len(batch), len(batch), err.Error(), nil
	}
	h := len(batch) / 2
	d1, b1, w1, err := s.ship(ctx, batch[:h], tries)
	if err != nil || d1 < h {
		return d1, b1, w1, err
	}
	d2, b2, w2, err := s.ship(ctx, batch[h:], tries)
	if w1 == "" {
		w1 = w2
	}
	return d1 + d2, b1 + b2, w1, err
}

// Handler is a slog.Handler that writes to another handler, the core's stderr, and also ships each
// record to logd, so the core's own lines are in /log and reach every action. The topic comes from a
// "topic" attribute, and is system otherwise; "object" and "event" attributes fill those fields.
type Handler struct {
	next  slog.Handler
	s     *Shipper
	attrs []slog.Attr
	group string
}

// NewHandler tees next to s.
func NewHandler(next slog.Handler, s *Shipper) *Handler { return &Handler{next: next, s: s} }

// Enabled implements slog.Handler.
func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

// Handle implements slog.Handler.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{Time: r.Time, Topic: "system", Program: "flintwalld", Facility: 3, Message: r.Message}
	switch {
	case r.Level >= slog.LevelError+4:
		e.Severity = Crit
	case r.Level >= slog.LevelError:
		e.Severity = Err
	case r.Level >= slog.LevelWarn:
		e.Severity = Warning
	case r.Level >= slog.LevelInfo+2:
		e.Severity = Notice
	case r.Level >= slog.LevelInfo:
		e.Severity = Info
	default:
		e.Severity = Debug
	}
	add := func(a slog.Attr) {
		v := a.Value.Resolve().String()
		switch a.Key {
		case "topic":
			if KnownTopic(v) {
				e.Topic = v
				return
			}
		case "object":
			e.Object = v
			return
		case "event":
			e.Event = v
			return
		}
		k := a.Key
		if h.group != "" {
			k = h.group + "." + k
		}
		e.Fields = append(e.Fields, Field{k, strings.TrimSpace(v)})
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		add(a)
		return true
	})
	h.s.Send(e)
	return h.next.Handle(ctx, r)
}

// WithAttrs implements slog.Handler.
func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	return &Handler{next: h.next.WithAttrs(as), s: h.s, attrs: append(append([]slog.Attr(nil), h.attrs...), as...), group: h.group}
}

// WithGroup implements slog.Handler.
func (h *Handler) WithGroup(name string) slog.Handler {
	g := name
	if h.group != "" {
		g = h.group + "." + name
	}
	return &Handler{next: h.next.WithGroup(name), s: h.s, attrs: h.attrs, group: g}
}
