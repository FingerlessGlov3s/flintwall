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

// A timed entry of a dynamic alias, read back after a core restart, ends by the clock that
// does not step: chronyd stepping the wall clock forward by a day does not end the block an hour early.
// IPv4 and IPv6 entries. The control is an entry whose time really has passed, which does end.
func TestRestoredTimedEntryIgnoresAWallClockStep(t *testing.T) {
	root := t.TempDir()
	cur := time.Now
	open := func() *Aliases {
		dir, err := store.OpenDir(root)
		if err != nil {
			t.Fatal(err)
		}
		a, err := newAliases(Options{Now: func() time.Time { return cur() }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	first := open()
	first.AddDynamic("blocked", "192.0.2.9", "trigger:x", time.Hour)
	first.AddDynamic("blocked", "2001:db8::9", "trigger:x", time.Hour)
	first.AddDynamic("blocked", "192.0.2.10", "trigger:x", 0) // no end: always stays

	for _, tc := range []struct {
		name string
		now  func() time.Time
		want int
	}{
		{"a day's wall clock step", func() time.Time { return testclock.StepWall(time.Now(), 24*time.Hour) }, 3},
		{"two hours really pass (control)", func() time.Time { return time.Now().Add(2 * time.Hour) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur = time.Now
			a := open()
			cur = tc.now
			a.Refresh(context.Background(), schema.EmptyConfig(), func() {})
			if got := len(a.st.Dynamic); got != tc.want {
				t.Errorf("%d entries held, want %d", got, tc.want)
			}
		})
	}
}
