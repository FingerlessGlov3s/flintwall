package bounded

import (
	"strings"
	"testing"
	"time"
)

func TestRoom(t *testing.T) {
	m := map[int]bool{} // value: lapsed
	for i := 0; i < 4; i++ {
		if !Room(m, i, 4, func(lapsed bool) bool { return lapsed }) {
			t.Fatalf("key %d refused under the limit", i)
		}
		m[i] = false
	}
	if Room(m, 99, 4, func(l bool) bool { return l }) {
		t.Error("a full table of live entries took a new key")
	}
	if !Room(m, 2, 4, func(l bool) bool { return l }) {
		t.Error("a full table refused a key it already holds")
	}
	m[1] = true
	if !Room(m, 99, 4, func(l bool) bool { return l }) || len(m) != 3 {
		t.Errorf("a lapsed entry did not make room: len %d", len(m))
	}
	if !Room(m, 7, 0, nil) {
		t.Error("a limit of 0 is no limit")
	}
}

func TestDropsAndGate(t *testing.T) {
	var d Drops
	if d.Say("x", "y") != "" {
		t.Error("said something with nothing refused")
	}
	d.Add()
	d.Add()
	if s := d.Say("advertisements", "16 an interface"); !strings.HasPrefix(s, "2 advertisements") {
		t.Error(s)
	}
	var g Gate
	now := time.Now()
	if !g.Allow("a", now, time.Second) || g.Allow("a", now.Add(time.Millisecond), time.Second) {
		t.Error("the gate let a second through in an interval")
	}
	if !g.Allow("b", now, time.Second) || !g.Allow("a", now.Add(2*time.Second), time.Second) {
		t.Error("the gate held another key, or never reopened")
	}
}

// A queue runs its items one at a time in order, turns away what does not fit and counts it, and the
// worker is the only goroutine that runs them. The first items are the control: they run.
func TestQueueRunsOneAtATimeAndTurnsAwayTheRest(t *testing.T) {
	q := NewQueue[int](3)
	for i := 0; i < 10; i++ {
		q.Offer(i)
	}
	if q.Dropped() != 7 {
		t.Fatalf("%d dropped, want 7", q.Dropped())
	}
	done := make(chan struct{})
	var got []int
	running := 0
	finished := make(chan struct{})
	go func() {
		q.Run(done, func(v int) {
			running++
			if running != 1 {
				t.Error("two items ran at once")
			}
			got = append(got, v)
			running--
			if len(got) == 3 {
				close(done)
			}
		})
		close(finished)
	}()
	<-finished
	if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 2 {
		t.Errorf("ran %v, want the first three in order", got)
	}
}

// Sweep walks a full table at most once each interval; the control is that it does make
// room when entries have lapsed and the interval has passed.
func TestSweepWalksOncePerInterval(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	m := map[int]int{}
	for i := 0; i < 100; i++ {
		m[i] = i
	}
	walks := 0
	live := func(v int) bool { walks++; return false } // nothing lapsed
	var s Sweep[int, int]
	for k := 1000; k < 1100; k++ {
		if s.Room(m, k, 100, now, time.Second, live) {
			t.Fatal("a full table with nothing lapsed gave room")
		}
	}
	if walks != 100 {
		t.Errorf("%d entries examined for 100 new keys, want one walk of 100", walks)
	}
	if !s.Room(m, 5, 100, now, time.Second, live) {
		t.Error("a key already held was refused")
	}
	// Entries lapse: after the interval the next new key walks and gets room.
	later := now.Add(2 * time.Second)
	if !s.Room(m, 2000, 100, later, time.Second, func(v int) bool { return v < 10 }) || len(m) != 90 {
		t.Errorf("no room made after the interval: %d held", len(m))
	}
	// Under the limit it costs nothing.
	if !s.Room(m, 3000, 100, later, time.Second, nil) {
		t.Error("room under the limit refused")
	}
}
