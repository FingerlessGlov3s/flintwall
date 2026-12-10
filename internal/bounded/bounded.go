// Package bounded is the one way a table fed from the network is kept small (A-2011). A table keyed
// by something a stranger chooses (a source address, a name, a sender's identity) has a limit, a
// way to make room from what has already lapsed, a count of what it turned away, and a gate so
// that a flood asks for one pass, not one per packet.
//
// Use Room before adding a new key, Drops for the count in status, and Gate before asking for
// work. What is refused is the new key: what the table holds already was heard first and stays,
// so a flood from many sources can't push a real entry out.
package bounded

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Room says whether m can take key: it already holds it, or it has fewer than max entries, or
// dead says some entries have lapsed and removing them makes space. It removes lapsed entries only
// when the table is full, so a table under its limit costs nothing. A max of 0 or less means
// no limit. The caller holds whatever lock guards m.
func Room[K comparable, V any](m map[K]V, key K, max int, dead func(V) bool) bool {
	if max <= 0 || len(m) < max {
		return true
	}
	if _, ok := m[key]; ok {
		return true
	}
	if dead != nil {
		for k, v := range m {
			if dead(v) {
				delete(m, k)
			}
		}
	}
	return len(m) < max
}

// Sweep is Room for a table that is full for long stretches: the walk for lapsed entries is made at
// most once each interval, so a flood of new keys into a full table costs one walk an interval and
// not one a key. The zero value is ready; the caller holds the lock that guards the table and the
// Sweep.
type Sweep[K comparable, V any] struct {
	last time.Time
}

// Room is the package's Room with the walk limited to once each every. A new key that finds the
// table full between two walks is refused, which is what a walk would have done when nothing had
// lapsed since the last one.
func (s *Sweep[K, V]) Room(m map[K]V, key K, max int, now time.Time, every time.Duration, dead func(V) bool) bool {
	if max <= 0 || len(m) < max {
		return true
	}
	if _, ok := m[key]; ok {
		return true
	}
	if dead != nil && (s.last.IsZero() || now.Sub(s.last) >= every || now.Before(s.last)) {
		s.last = now
		for k, v := range m {
			if dead(v) {
				delete(m, k)
			}
		}
	}
	return len(m) < max
}

// Drops counts what a table turned away, for status. The zero value is ready.
type Drops struct {
	n atomic.Uint64
}

// Add counts one refusal.
func (d *Drops) Add() { d.n.Add(1) }

// Count is how many have been refused since the process started.
func (d *Drops) Count() uint64 { return d.n.Load() }

// Say is a status line for the count, or "" when nothing was refused. what names the thing
// refused ("router advertisements from other routers") and limit what the table holds ("16 for each
// interface").
func (d *Drops) Say(what, limit string) string {
	n := d.n.Load()
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d %s were not kept: the table holds %s", n, what, limit)
}

// Gate lets one event per key through each interval, so a flood asks for one pass. The zero value
// is ready, and it forgets keys that are older than the interval when it grows past 256.
type Gate struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// Allow says whether key may proceed at now, and notes that it did.
func (g *Gate) Allow(key string, now time.Time, every time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = map[string]time.Time{}
	}
	if t, ok := g.last[key]; ok && now.Sub(t) < every {
		return false
	}
	if len(g.last) >= 256 {
		for k, t := range g.last {
			if now.Sub(t) >= every {
				delete(g.last, k)
			}
		}
	}
	// The keys are interface names or the like, a few; if a stranger could choose them the caller
	// bounds them first, so this is not a second unbounded table.
	g.last[key] = now
	return true
}

// Queue hands work to one worker from any number of producers, holding at most size items. An item
// offered to a full queue is turned away and counted, so a flood of events asks for one worker's pace
// and not for a process or a goroutine each. One worker runs the items one at a time, in
// the order they came.
type Queue[T any] struct {
	ch    chan T
	drops Drops
}

// NewQueue makes a queue of size items.
func NewQueue[T any](size int) *Queue[T] { return &Queue[T]{ch: make(chan T, max(size, 1))} }

// Offer queues an item, or counts it as turned away and says false.
func (q *Queue[T]) Offer(v T) bool {
	select {
	case q.ch <- v:
		return true
	default:
		q.drops.Add()
		return false
	}
}

// Dropped is how many items were turned away.
func (q *Queue[T]) Dropped() uint64 { return q.drops.Count() }

// Run takes items one at a time until done is closed, then returns without taking more.
func (q *Queue[T]) Run(done <-chan struct{}, handle func(T)) {
	for {
		select {
		case <-done:
			return
		case v := <-q.ch:
			handle(v)
		}
	}
}
