package replica

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Status read the stream's counts under the replicator's lock, and Put read the epoch under the
// stream's lock, which takes the replicator's. Both sides run here with a deadline; a lock order can't
// be found by the race detector.
func TestStatusAndPutDoNotDeadlock(t *testing.T) {
	p := newPair(t, good, goodA)
	done := make(chan struct{})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			p.ra.Runtime.Put("alias-entry", "k"+strconv.Itoa(i%50), nil, time.Time{})
			p.ra.Runtime.Remove("alias-entry", "k"+strconv.Itoa(i%50))
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			p.ra.Status()
		}
	}()
	go func() { time.Sleep(1500 * time.Millisecond); close(stop); wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Status and Put are deadlocked: the replicator's lock and the stream's are taken in opposite orders")
	}
	// Positive control: the epoch the stream stamps is the replicator's, and follows Promote.
	n := p.ra.Promote()
	p.ra.Runtime.Put("alias-entry", "ctl", nil, time.Time{})
	p.ra.Runtime.mu.Lock()
	got := p.ra.Runtime.held["alias-entry/ctl"].Epoch
	p.ra.Runtime.mu.Unlock()
	if got != n {
		t.Errorf("an entry made after Promote has epoch %d, want %d", got, n)
	}
}

// With the send queue at its limit a put must not copy the queue.
func TestFullSendQueueDoesNotCopyPerPut(t *testing.T) {
	oh, op := maxHeld, maxPending
	maxHeld, maxPending = 1<<22, 1<<17
	defer func() { maxHeld, maxPending = oh, op }()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	fill := func(r *Runtime, n int) time.Duration {
		st := time.Now()
		for i := 0; i < n; i++ {
			r.Put("alias-entry", fmt.Sprintf("a%d", i), nil, now.Add(time.Hour))
		}
		return time.Since(st)
	}
	r := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	fill(r, maxPending)
	full := fill(r, 2000) // each beyond the limit used to copy 131072 entries
	ctl := fill(NewRuntime(func() int { return 1 }, func() time.Time { return now }), 2000)
	if full > 20*ctl+50*time.Millisecond {
		t.Errorf("2000 puts into a full queue took %v, an empty one %v", full, ctl)
	}
	r.mu.Lock()
	n := len(r.pending)
	r.mu.Unlock()
	if n > maxPending {
		t.Errorf("queue holds %d, limit %d", n, maxPending)
	}
	var lag int
	for _, v := range r.Lag() {
		lag += v
	}
	if lag != n {
		t.Errorf("lag %d but %d queued", lag, n)
	}
	// The newest are kept (control for the drop).
	r.mu.Lock()
	last := r.pending[len(r.pending)-1].Key
	r.mu.Unlock()
	if last != "a1999" {
		t.Errorf("newest queued is %s", last)
	}
}

// With the rate at 0 (runtime-state-sync=no) nothing is queued, and a later Resend still sends what is held.
func TestNothingQueuedWhileSyncOff(t *testing.T) {
	r := NewRuntime(func() int { return 1 }, nil)
	r.SetRate(1000, false)
	r.Put("alias-entry", "a", nil, time.Time{})
	r.mu.Lock()
	n := len(r.pending)
	r.mu.Unlock()
	if n != 0 {
		t.Errorf("queued %d with sync off", n)
	}
	r.SetRate(1000, true)
	r.Put("alias-entry", "b", nil, time.Time{})
	r.Resend()
	if got := len(r.Take()); got != 2 {
		t.Errorf("after Resend took %d, want 2 (a was held while off)", got)
	}
}

// Entries dropped from a full queue mark the stream for a resend once it drains.
func TestDroppedFromQueueAreResent(t *testing.T) {
	oh, op := maxHeld, maxPending
	maxHeld, maxPending = 1000, 10
	defer func() { maxHeld, maxPending = oh, op }()
	r := NewRuntime(func() int { return 1 }, nil)
	for i := 0; i < 30; i++ {
		r.Put("alias-entry", fmt.Sprintf("a%02d", i), nil, time.Time{})
	}
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		for _, e := range r.Take() {
			seen[e.Key] = true
		}
	}
	if len(seen) != 30 {
		t.Errorf("only %d of 30 held entries were ever sent after the queue drained", len(seen))
	}
}

// A full held table is not walked again for every new key.
func TestFullHeldTableIsNotWalkedPerKey(t *testing.T) {
	oh := maxHeld
	maxHeld = 1 << 18
	defer func() { maxHeld = oh }()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	r := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	es := make([]Entry, 0, maxHeld)
	for i := 0; i < maxHeld; i++ {
		es = append(es, Entry{Class: "alias-entry", Key: fmt.Sprintf("k%d", i), Epoch: 1, Revision: int64(i + 1), Expires: now.Add(time.Hour)})
	}
	r.Receive(context.Background(), es)
	extra := make([]Entry, 0, 500)
	for i := 0; i < 500; i++ {
		extra = append(extra, Entry{Class: "alias-entry", Key: fmt.Sprintf("x%d", i), Epoch: 1, Revision: int64(i + 1), Expires: now.Add(time.Hour)})
	}
	st := time.Now()
	r.Receive(context.Background(), extra)
	d := time.Since(st)
	if d > 500*time.Millisecond {
		t.Errorf("500 new keys into a full table took %v", d)
	}
	if got := r.Unkept()["alias-entry"]; got != 500 {
		t.Errorf("unkept %d, want 500", got)
	}
	// Control: when entries do lapse, room is made.
	now = now.Add(2 * time.Hour)
	r.Receive(context.Background(), extra[:1])
	r.mu.Lock()
	_, ok := r.held["alias-entry/x0"]
	r.mu.Unlock()
	if !ok {
		t.Errorf("lapsed entries didn't make room after time passed")
	}
}
