package testclock

import (
	"testing"
	"time"
)

// A stepped time is later by the wall clock and not by the monotonic one, so Before between two times
// that both have a reading follows the monotonic one. Control: Add moves both.
func TestStepWallMovesOnlyTheWallClock(t *testing.T) {
	now := time.Now()
	stepped := StepWall(now, 72*time.Hour)
	if got := stepped.Round(0).Sub(now.Round(0)); got != 72*time.Hour {
		t.Fatalf("the wall clock moved by %v", got)
	}
	if got := stepped.Sub(now); got < 0 || got > time.Second {
		t.Errorf("both have a reading, so the difference is the monotonic one: %v", got)
	}
	if got := now.Add(72 * time.Hour).Sub(now); got != 72*time.Hour {
		t.Errorf("control: Add moved the difference by %v", got)
	}
	if now.Round(0).Before(StepWall(now, 72*time.Hour).Round(0)) != true {
		t.Error("with the reading stripped a stepped time is later")
	}
}
