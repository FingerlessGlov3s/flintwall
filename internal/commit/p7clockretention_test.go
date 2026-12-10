package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// A clock a year ahead removes no revision by age: not while the clock subsystem says it has
// not synchronised, and not when one pass would take most of the history. The control is the same age
// setting with an honest clock, which removes the old ones.
func TestAgeRetentionIsNotDecidedByAWrongClock(t *testing.T) {
	// Eight old revisions, three days pass, nine more; history-retention is 2 days.
	mk := func() *testbox.Box {
		b, a := settingsBox(t)
		setSettings(t, b, a, testbox.F{"history-retention": "2d"})
		grace := []string{"1m", "2m", "3m"}
		for i := 0; i < 6; i++ {
			setSettings(t, b, a, testbox.F{"safe-mode-grace": grace[i%3]})
		}
		b.Clock.Advance(72 * time.Hour)
		for i := 0; i < 9; i++ {
			setSettings(t, b, a, testbox.F{"safe-mode-grace": grace[(i+1)%3]})
		}
		return b
	}
	hasRev := func(b *testbox.Box, rev int) bool { _, err := b.Engine.HistoryAt(rev); return err == nil }
	const old = 2

	b := mk()
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if hasRev(b, old) {
		t.Fatal("control: a revision 3 days old survived history-retention=2d")
	}

	// A clock a year ahead: every revision is old, most would go at once, so none does.
	b2 := mk()
	b2.Clock.Advance(365 * 24 * time.Hour)
	if err := b2.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !hasRev(b2, old) {
		t.Error("a pass that would remove most of the history removed it by age")
	}

	// A clock not synchronised: the pass that works with an honest clock removes none.
	b3 := mk()
	commit.RaiseAlarmForTest(b3.Engine, "clock-unsynced", "no source answered")
	if err := b3.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !hasRev(b3, old) {
		t.Error("history was removed by age while the clock was not synchronised")
	}
}
