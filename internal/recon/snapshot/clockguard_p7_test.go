package snapshot

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
)

// A forward step of the clock holds the retention cut; the same hours passing cut it. The count of
// snapshots read from the box's own bookkeeping decides, not a flag the test sets.
func TestRetentionIsHeldAfterAForwardClockStep(t *testing.T) {
	t.Setenv("TZ", "UTC")
	run := func(step bool) int {
		z := newZfs()
		now := time.Date(2026, 3, 1, 10, 5, 0, 0, time.UTC)
		var el time.Duration
		s := newSub(z, &now)
		s.o.Guard = clockguard.New(func() time.Time { return now }, func() time.Duration { return el })
		s.o.Guard.Check()
		s.set, s.applied = Settings{Keep: Keep{Hourly: 2}}, true
		ctx := context.Background()
		for h := 0; h < 3; h++ {
			now = time.Date(2026, 3, 1, 10+h, 5, 0, 0, time.UTC)
			el += time.Hour
			s.Tick(ctx)
		}
		// Three hours later, by the clock passing or by a step.
		now = now.Add(3 * time.Hour)
		if !step {
			el += 3 * time.Hour
		}
		s.Tick(ctx)
		return len(z.snaps)
	}
	if got := run(false); got != 2 {
		t.Fatalf("control: with the hours passing %d snapshots are left, want 2", got)
	}
	if got := run(true); got <= 2 {
		t.Errorf("a forward step cut the snapshots: %d left", got)
	}
}
