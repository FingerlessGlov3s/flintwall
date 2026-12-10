package disk

import (
	"testing"
	"time"
)

// A burst of one class on one pool is one line and one pass, then a count; another class or pool, and a
// new burst after a quiet window, are their own lines. The controls are those: they must still be logged.
func TestFloodLimiterFoldsABurst(t *testing.T) {
	l := &FloodLimiter{Window: 5 * time.Second}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if first, _ := l.Note("ereport.fs.zfs.data", "zroot", t0); !first {
		t.Fatal("the first event of a burst must be logged")
	}
	for i := 1; i <= 10000; i++ {
		if first, _ := l.Note("ereport.fs.zfs.data", "zroot", t0.Add(time.Duration(i)*time.Microsecond*400)); first {
			t.Fatalf("event %d of the burst got its own line", i)
		}
	}
	// Control: another class, and another pool, are not folded into it.
	if first, _ := l.Note("ereport.fs.zfs.io", "zroot", t0.Add(time.Second)); !first {
		t.Error("another class was folded")
	}
	if first, _ := l.Note("ereport.fs.zfs.data", "other", t0.Add(time.Second)); !first {
		t.Error("another pool was folded")
	}
	// Control: after the window the next event is logged with the count it follows.
	first, before := l.Note("ereport.fs.zfs.data", "zroot", t0.Add(6*time.Second))
	if !first || before != 10000 {
		t.Errorf("after the window: first=%v count=%d, want true and 10000", first, before)
	}
}

func TestFloodLimiterFlushReportsABurstThatStopped(t *testing.T) {
	l := &FloodLimiter{Window: 5 * time.Second}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.Note("ereport.a", "p", t0)
	l.Note("ereport.a", "p", t0.Add(time.Second))
	l.Note("ereport.a", "p", t0.Add(2*time.Second))
	if got := l.Flush(t0.Add(3 * time.Second)); len(got) != 0 {
		t.Errorf("a window still open: %v", got)
	}
	got := l.Flush(t0.Add(6 * time.Second))
	if len(got) != 1 || got[0].Count != 2 || got[0].Class != "ereport.a" {
		t.Errorf("flush: %+v", got)
	}
	// A lone event left no count and is forgotten, so the next one is logged.
	l.Note("ereport.b", "p", t0)
	if got := l.Flush(t0.Add(6 * time.Second)); len(got) != 0 {
		t.Errorf("a lone event: %+v", got)
	}
	if first, _ := l.Note("ereport.b", "p", t0.Add(7*time.Second)); !first {
		t.Error("after a quiet window the event is folded")
	}
}
