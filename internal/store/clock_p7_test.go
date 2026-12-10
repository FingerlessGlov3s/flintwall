package store

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testclock"
)

type wallRec struct {
	A    time.Time            `json:"a"`
	P    *time.Time           `json:"p"`
	S    []time.Time          `json:"s"`
	M    map[string]time.Time `json:"m"`
	Zero time.Time            `json:"zero"`
}

// AtWall writes each time as the wall clock reads at the save, whatever step came between, and
// leaves the original alone. Control: with no step the wall readings are unchanged.
func TestAtWallFollowsTheSteadyClock(t *testing.T) {
	now := time.Now()
	then := OnClock(now, now.Add(-time.Hour).Round(0))
	for _, step := range []time.Duration{0, 48 * time.Hour} {
		at := testclock.StepWall(now, step)
		in := wallRec{A: then, P: &then, S: []time.Time{then}, M: map[string]time.Time{"k": then}}
		out := AtWall(at, in)
		want := at.Round(0).Add(-time.Hour)
		for name, got := range map[string]time.Time{"A": out.A, "P": *out.P, "S": out.S[0], "M": out.M["k"]} {
			if d := got.Sub(want); d < -time.Millisecond || d > time.Millisecond {
				t.Errorf("step %v, %s: wall %v, want %v", step, name, got, want)
			}
		}
		if !out.Zero.IsZero() {
			t.Errorf("a zero time was changed")
		}
		if !in.A.Equal(then) || in.P != &then {
			t.Errorf("the original was changed")
		}
	}
}
