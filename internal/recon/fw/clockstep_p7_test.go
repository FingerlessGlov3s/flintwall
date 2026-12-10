package fw

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testclock"
)

// An entry saved after the wall clock stepped while the core ran keeps its hour at the next
// start. IPv4 and IPv6. Control: a record saved with no step reads the same, and an entry two hours
// past its end by the elapsed clock does end.
func TestAStepWhileRunningIsNotSavedIntoATimedEntry(t *testing.T) {
	for _, step := range []time.Duration{0, 24 * time.Hour} {
		root := t.TempDir()
		cur := time.Now
		open := func(now func() time.Time) *Aliases {
			dir, err := store.OpenDir(root)
			if err != nil {
				t.Fatal(err)
			}
			a, err := newAliases(Options{Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		first := open(func() time.Time { return cur() })
		first.AddDynamic("blocked", "192.0.2.9", "trigger:x", time.Hour)
		cur = func() time.Time { return testclock.StepWall(time.Now(), step) }
		first.AddDynamic("blocked", "2001:db8::9", "trigger:x", time.Hour)

		a := open(cur)
		a.Refresh(context.Background(), schema.EmptyConfig(), func() {})
		if got := len(a.st.Dynamic); got != 2 {
			t.Errorf("step %v: %d entries held after the restart, want 2", step, got)
		}
		late := open(func() time.Time { return cur().Add(2 * time.Hour) })
		late.Refresh(context.Background(), schema.EmptyConfig(), func() {})
		if got := len(late.st.Dynamic); got != 0 {
			t.Errorf("step %v, control: %d entries held two hours past their end", step, got)
		}
	}
}
