package commit

import "sync"

// bus delivers events to subscribers. A slow subscriber loses events and is told how
// many: it must never hold up a commit.
type bus struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
}

// Subscription receives events.
type Subscription struct {
	C       chan Event
	mu      sync.Mutex
	dropped int
}

// Dropped returns how many events have been lost to a full channel.
func (s *Subscription) Dropped() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// Subscribe starts receiving events, and the returned function stops it.
func (e *Engine) Subscribe() (*Subscription, func()) { return e.SubscribeN(64) }

// SubscribeN is Subscribe with a channel n deep, for a subscriber that fans events out (the event
// socket's hub takes 1,024).
func (e *Engine) SubscribeN(n int) (*Subscription, func()) {
	s := &Subscription{C: make(chan Event, n)}
	e.bus.mu.Lock()
	defer e.bus.mu.Unlock()
	if e.bus.subs == nil {
		e.bus.subs = map[*Subscription]struct{}{}
	}
	e.bus.subs[s] = struct{}{}
	return s, func() {
		e.bus.mu.Lock()
		defer e.bus.mu.Unlock()
		delete(e.bus.subs, s)
	}
}

func (b *bus) publish(ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		select {
		case s.C <- ev:
		default:
			s.mu.Lock()
			s.dropped++
			s.mu.Unlock()
		}
	}
}

// Publish puts something a subsystem noticed on the bus, such as a check changing state.
func (e *Engine) Publish(kind, detail string) {
	e.bus.publish(Event{Kind: kind, Time: e.now().UTC(), Detail: detail})
}

// PublishEvent puts a full event on the bus: one that is about a path, is for one user or session, or
// has a body.
func (e *Engine) PublishEvent(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = e.now().UTC()
	}
	e.bus.publish(ev)
}
