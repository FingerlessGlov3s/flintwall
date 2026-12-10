package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func settingsBox(t *testing.T, tune ...func(*commit.Options)) (*testbox.Box, commit.Actor) {
	t.Helper()
	b := testbox.New(t, tune...)
	a := b.Session("alice")
	b.Base(a)
	return b, a
}

func setSettings(t *testing.T, b *testbox.Box, a commit.Actor, f testbox.F) {
	t.Helper()
	c := b.Candidate(a)
	if !b.Set(a, c, system.SettingsPath, "", f) {
		t.Fatal("set refused")
	}
	b.MustApply(a, c)
}

// safe-mode-grace is read from the running config when safe mode starts: the row, when set, over the
// daemon's flag; unset, the flag.
func TestSafeModeGraceComesFromTheConfig(t *testing.T) {
	b, a := settingsBox(t, func(o *commit.Options) { o.SafeModeGrace = 30 * time.Second })
	on := func() string {
		t.Helper()
		st, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		g := st.Grace
		if err := b.Engine.SafeModeOff(bg, a); err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := on(); g != "30s" {
		t.Fatalf("unset: %s, want the flag's 30s", g)
	}
	setSettings(t, b, a, testbox.F{"safe-mode-grace": "2m"})
	if g := on(); g != "2m" {
		t.Fatalf("set to 2m: %s", g)
	}
}

// candidate-retention likewise: a candidate untouched for longer than the row says is dropped, and one
// inside it stays; unset, the flag's.
func TestCandidateRetentionComesFromTheConfig(t *testing.T) {
	b, a := settingsBox(t, func(o *commit.Options) { o.CandidateRetention = 7 * 24 * time.Hour })
	setSettings(t, b, a, testbox.F{"candidate-retention": "2h"})
	young := b.Candidate(a)
	b.Clock.Advance(90 * time.Minute)
	b.Engine.Tick(bg)
	if _, err := b.Engine.View(a, young); err != nil {
		t.Fatalf("a candidate inside its retention was dropped: %v", err)
	}
	b.Clock.Advance(40 * time.Minute) // 130 minutes untouched
	b.Engine.Tick(bg)
	if _, err := b.Engine.View(a, young); err == nil {
		t.Fatal("a candidate past its retention was kept")
	}
	// Control: with the row cleared, the flag's seven days keeps one for a day.
	c := b.Candidate(a)
	if !b.Set(a, c, system.SettingsPath, "", testbox.F{"candidate-retention": "168h"}) {
		t.Fatal("set refused")
	}
	b.MustApply(a, c)
	old := b.Candidate(a)
	b.Clock.Advance(26 * time.Hour)
	b.Engine.Tick(bg)
	if _, err := b.Engine.View(a, old); err != nil {
		t.Fatalf("with 7 days, a day-old candidate was dropped: %v", err)
	}
}

// history-retention as a number of commits overrides the flag's, and as a duration keeps what is
// younger; the commit a running config stands on is never pruned.
func TestHistoryRetentionComesFromTheConfig(t *testing.T) {
	has := func(b *testbox.Box, rev int) bool { _, err := b.Engine.HistoryAt(rev); return err == nil }
	// A count in the row wins over a flag of 2.
	b, a := settingsBox(t, func(o *commit.Options) { o.HistoryRetention = 2 })
	setSettings(t, b, a, testbox.F{"history-retention": "100"})
	setSettings(t, b, a, testbox.F{"safe-mode-grace": "1m"})
	setSettings(t, b, a, testbox.F{"safe-mode-grace": "2m"})
	b.Clock.Advance(2 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !has(b, 1) {
		t.Error("revision 1 was pruned although history-retention is 100 commits")
	}
	// Control: unset, the flag's 2 prunes it.
	b2, a2 := settingsBox(t, func(o *commit.Options) { o.HistoryRetention = 2 })
	setSettings(t, b2, a2, testbox.F{"safe-mode-grace": "1m"})
	setSettings(t, b2, a2, testbox.F{"safe-mode-grace": "2m"})
	setSettings(t, b2, a2, testbox.F{"safe-mode-grace": "3m"})
	b2.Clock.Advance(2 * time.Hour)
	if err := b2.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if has(b2, 1) {
		t.Error("revision 1 was kept with the flag at 2 and the row unset")
	}

	// A duration: commits older than it go, younger stay.
	b3, a3 := settingsBox(t)
	setSettings(t, b3, a3, testbox.F{"history-retention": "2d"})
	setSettings(t, b3, a3, testbox.F{"safe-mode-grace": "1m"})
	old := func() int { rev, _ := b3.Engine.Running(); return rev }()
	b3.Clock.Advance(72 * time.Hour)
	setSettings(t, b3, a3, testbox.F{"safe-mode-grace": "2m"})
	young := func() int { rev, _ := b3.Engine.Running(); return rev }()
	b3.Clock.Advance(time.Hour)
	if err := b3.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if has(b3, old) {
		t.Errorf("revision %d, 3 days old, survived history-retention=2d", old)
	}
	if !has(b3, young) {
		t.Errorf("revision %d, an hour old, was pruned by history-retention=2d", young)
	}
}
