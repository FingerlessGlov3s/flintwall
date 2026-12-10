package lldp

import (
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// Limits (A-1539): what a hostile or merely busy segment can make this box hold.
const (
	MaxPerPort = 4
	MaxTotal   = 256
	// RatePerSecond is the frames a port reads in a second; what is over is dropped unread.
	RatePerSecond = 10
	// MaxHold is the longest a neighbour is kept without a refresh, whatever lifetime its frame
	// names: the usual lifetime is 120 seconds and the field allows 65535.
	MaxHold = 10 * time.Minute
)

func hold(ttl uint16) time.Duration {
	if d := time.Duration(ttl) * time.Second; d < MaxHold {
		return d
	}
	return MaxHold
}

// Counters are 802.1AB's, and ours.
type Counters struct {
	Sent, Received, Discarded, TLVsDiscarded, AgedOut, TooMany, RateLimited uint64
	// NotSent counts frames that were due and could not be sent (A-5437).
	NotSent uint64
}

// Neighbor is one neighbour on one port.
type Neighbor struct {
	Port     string
	SrcMAC   net.HardwareAddr
	Frame    Frame
	LastSeen time.Time
	Expires  time.Time
}

type limiter struct {
	window time.Time
	n      int
}

// Table holds the neighbours of every port and the counters.
type Table struct {
	mu    sync.Mutex
	rows  map[string]*Neighbor // port + chassis + port id
	ports map[string]*Counters
	rate  map[string]*limiter
	// Event is told of a neighbour seen or gone ("seen" or "gone"), for the log.
	Event func(kind string, n Neighbor)
}

// NewTable makes an empty table.
func NewTable() *Table {
	return &Table{rows: map[string]*Neighbor{}, ports: map[string]*Counters{}, rate: map[string]*limiter{}}
}

func (t *Table) counters(port string) *Counters {
	c := t.ports[port]
	if c == nil {
		c = &Counters{}
		t.ports[port] = c
	}
	return c
}

// Allow is the per-port rate limit: at most RatePerSecond frames in each second.
func (t *Table) Allow(port string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.rate[port]
	if l == nil {
		l = &limiter{}
		t.rate[port] = l
	}
	if now.Sub(l.window) >= time.Second || now.Before(l.window) {
		l.window, l.n = now, 0
	}
	l.n++
	if l.n > RatePerSecond {
		t.counters(port).RateLimited++
		return false
	}
	return true
}

// Discard counts a frame that could not be read.
func (t *Table) Discard(port string) {
	t.mu.Lock()
	t.counters(port).Discarded++
	t.mu.Unlock()
}

// Sent counts a frame sent.
func (t *Table) Sent(port string) {
	t.mu.Lock()
	t.counters(port).Sent++
	t.mu.Unlock()
}

// NotSent counts a frame that was due and not sent.
func (t *Table) NotSent(port string) {
	t.mu.Lock()
	t.counters(port).NotSent++
	t.mu.Unlock()
}

// Add takes a frame that decoded: a new neighbour, a refresh, or a TTL of 0 that removes one.
func (t *Table) Add(port string, src net.HardwareAddr, f Frame, now time.Time) {
	var ev events
	// The events are told after the lock is let go: the callback logs, and the log takes the engine's
	// lock, which the port view holds while it reads this table.
	defer func() { ev.tell(t) }()
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.counters(port)
	c.TLVsDiscarded += uint64(f.TLVsDiscarded)
	k := port + "|" + f.Chassis.key() + "|" + f.Port.key()
	if f.TTL == 0 {
		if n, ok := t.rows[k]; ok {
			delete(t.rows, k)
			ev.add("gone", *n)
		}
		c.Received++
		return
	}
	if n, ok := t.rows[k]; ok {
		n.Frame, n.SrcMAC, n.LastSeen, n.Expires = f, src, now, now.Add(hold(f.TTL))
		c.Received++
		return
	}
	onPort := 0
	for _, n := range t.rows {
		if n.Port == port {
			onPort++
		}
	}
	// At a cap the neighbour heard from longest ago is put out, so forged identities cannot hold a
	// port's places for the lifetime they chose; an identity that keeps sending keeps its
	// row. The lifetime kept is clamped too, to MaxHold.
	if onPort >= MaxPerPort {
		t.evictOldest(c, &ev, func(n *Neighbor) bool { return n.Port == port })
	}
	if len(t.rows) >= MaxTotal {
		t.evictOldest(c, &ev, func(*Neighbor) bool { return true })
	}
	n := &Neighbor{Port: port, SrcMAC: src, Frame: f, LastSeen: now, Expires: now.Add(hold(f.TTL))}
	t.rows[k] = n
	c.Received++
	ev.add("seen", *n)
}

// events are what happened while the table's lock was held, told to Event once it is let go.
type events []struct {
	kind string
	n    Neighbor
}

func (e *events) add(kind string, n Neighbor) {
	*e = append(*e, struct {
		kind string
		n    Neighbor
	}{kind, n})
}

// tell must run after the table's lock is released (defer it before the lock is taken).
func (e events) tell(t *Table) {
	if t.Event == nil {
		return
	}
	for _, x := range e {
		t.Event(x.kind, x.n)
	}
}

// Sweep forgets neighbours whose TTL has run out.
func (t *Table) Sweep(now time.Time) {
	var ev events
	defer func() { ev.tell(t) }()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, n := range t.rows {
		if !now.Before(n.Expires) {
			delete(t.rows, k)
			t.counters(n.Port).AgedOut++
			ev.add("gone", *n)
		}
	}
}

// Forget drops everything heard on a port, as when the port stops listening.
func (t *Table) Forget(port string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, n := range t.rows {
		if n.Port == port {
			delete(t.rows, k)
		}
	}
}

// Neighbors is a copy of the table, in order.
func (t *Table) Neighbors() []Neighbor {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Neighbor, 0, len(t.rows))
	for _, n := range t.rows {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return fmt.Sprint(out[i].Frame.Chassis.key(), out[i].Frame.Port.key()) < fmt.Sprint(out[j].Frame.Chassis.key(), out[j].Frame.Port.key())
	})
	return out
}

// Counters is a copy of a port's counters. A read makes no entry: a candidate's Desired reads ports
// the running config may not have (A-4008).
func (t *Table) Counters(port string) Counters {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.ports[port]; c != nil {
		return *c
	}
	return Counters{}
}

// evictOldest puts out the neighbour matching which that was heard from longest ago, counting it as
// a neighbour turned away for room. The caller holds the lock.
func (t *Table) evictOldest(c *Counters, ev *events, which func(*Neighbor) bool) {
	var ok string
	var old *Neighbor
	for k, n := range t.rows {
		if !which(n) {
			continue
		}
		if old == nil || n.LastSeen.Before(old.LastSeen) || (n.LastSeen.Equal(old.LastSeen) && k < ok) {
			ok, old = k, n
		}
	}
	if old != nil {
		delete(t.rows, ok)
		c.TooMany++
		ev.add("gone", *old)
	}
}
