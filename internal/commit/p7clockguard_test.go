package commit_test

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// auditSpread is a box whose audit log holds about twelve days of entries in small segments, one commit a day.
func auditSpread(t *testing.T) *testbox.Box {
	t.Helper()
	b := testbox.New(t)
	root := b.Session("root")
	commit.SegmentAuditForTest(b.Engine, 1500)
	for i := 0; i < 12; i++ {
		c := b.Candidate(root)
		b.Add(root, c, fake.Link.Path, F{"name": "lan" + strings.Repeat("x", i)})
		b.MustApply(root, c)
		b.Clock.Advance(24 * time.Hour)
	}
	return b
}

func firstSeq(t *testing.T, b *testbox.Box) int64 {
	t.Helper()
	st, err := commit.AuditStatusForTest(b.Engine)
	if err != nil {
		t.Fatal(err)
	}
	return st.FirstSeq
}

// The clock stepped forward two years removes nothing that is kept by age and raises an alarm; put
// back, the cut goes ahead and the alarm ends. The control is the same retention with an honest clock, which
// cuts the oldest segments and raises nothing, and a clock that advanced (time passing) the same distance.
func TestForwardClockStepHoldsTheAuditCut(t *testing.T) {
	const ret = 8 * 24 * time.Hour

	// Control: an honest clock cuts.
	h := auditSpread(t)
	before := firstSeq(t, h)
	h.Engine.Tick(bg)
	commit.PruneAuditForTest(h.Engine, ret, 1<<40)
	h.Engine.Tick(bg)
	if firstSeq(t, h) <= before {
		t.Fatal("control: an honest clock removed nothing past the retention")
	}
	if _, ok := engineAlarm(h.Engine, "retention-held"); ok {
		t.Fatalf("control: the alarm is up with an honest clock: %+v", h.Engine.Alarms())
	}

	// A step of two years.
	b := auditSpread(t)
	before = firstSeq(t, b)
	b.Engine.Tick(bg)
	b.Clock.Step(2 * 365 * 24 * time.Hour)
	b.Engine.Tick(bg)
	commit.PruneAuditForTest(b.Engine, ret, 1<<40)
	b.Engine.Tick(bg)
	if got := firstSeq(t, b); got != before {
		t.Errorf("a two year step removed entries %d to %d", before, got-1)
	}
	al, ok := engineAlarm(b.Engine, "retention-held")
	if !ok || !strings.Contains(al.Detail, "audit log") {
		t.Fatalf("no retention-held alarm naming the audit log: %+v", b.Engine.Alarms())
	}

	// The clock put back: the cut goes ahead and the alarm ends.
	b.Clock.Step(-2 * 365 * 24 * time.Hour)
	b.Engine.Tick(bg)
	commit.PruneAuditForTest(b.Engine, ret, 1<<40)
	b.Engine.Tick(bg)
	if firstSeq(t, b) <= before {
		t.Error("after the clock was put back the cut did not go ahead")
	}
	if _, ok := engineAlarm(b.Engine, "retention-held"); ok {
		t.Errorf("the alarm stands after the clock was put back: %+v", b.Engine.Alarms())
	}
}

// A step too small for the one-pass cap to see (two days, so a third of the log is past its retention) is
// held all the same: only the guard's own reading of the step can do it. Control: the same days passing
// cut the same segments.
func TestSmallForwardStepIsHeldWhereTimePassingIsNot(t *testing.T) {
	const ret = 10 * 24 * time.Hour
	for _, tc := range []struct {
		name  string
		move  func(*testbox.Box)
		wants bool // the cut goes ahead
	}{
		{"time passing", func(b *testbox.Box) { b.Clock.Advance(2 * 24 * time.Hour) }, true},
		{"a step", func(b *testbox.Box) { b.Clock.Step(2 * 24 * time.Hour) }, false},
	} {
		b := auditSpread(t)
		before := firstSeq(t, b)
		b.Engine.Tick(bg)
		tc.move(b)
		b.Engine.Tick(bg)
		commit.PruneAuditForTest(b.Engine, ret, 1<<40)
		if cut := firstSeq(t, b) > before; cut != tc.wants {
			t.Errorf("%s: cut=%v, want %v", tc.name, cut, tc.wants)
		}
	}
}

// A refusal by the one-pass cap that stands for 7 days on the audit log is accepted: the cut goes ahead and
// the alarm says it was let through. Control: at six days it is still refused, with the alarm saying when
// it gives way. A box with a short retention and a log that is mostly past it, as after an install with the
// wrong clock, is the case.
func TestACapRefusalStandingSevenDaysIsAccepted(t *testing.T) {
	const ret = 2 * 24 * time.Hour // most of twelve days is past it
	b := auditSpread(t)
	before := firstSeq(t, b)
	cut := func() {
		commit.PruneAuditForTest(b.Engine, ret, 1<<40)
		b.Engine.Tick(bg)
	}
	cut()
	if got := firstSeq(t, b); got != before {
		t.Fatalf("the cap did not refuse: %d to %d", before, got)
	}
	al, ok := engineAlarm(b.Engine, "retention-held")
	if !ok || !strings.Contains(al.Detail, "7 days") {
		t.Fatalf("the refusal does not say when it gives way: %+v", b.Engine.Alarms())
	}
	for i := 0; i < 6; i++ {
		b.Clock.Advance(24 * time.Hour)
		cut()
	}
	if got := firstSeq(t, b); got != before {
		t.Fatalf("accepted before 7 days: %d to %d", before, got)
	}
	b.Clock.Advance(25 * time.Hour)
	cut()
	if firstSeq(t, b) <= before {
		t.Fatal("not accepted after 7 days")
	}
	al, ok = engineAlarm(b.Engine, "retention-held")
	if !ok || !strings.Contains(al.Detail, "let through") || !strings.Contains(al.Detail, "audit log") {
		t.Fatalf("the alarm does not say the cut was let through: %+v", b.Engine.Alarms())
	}
	// A day on, the note has gone and so has the alarm.
	b.Clock.Advance(clockguard.NotesFor + time.Hour)
	cut()
	if _, ok := engineAlarm(b.Engine, "retention-held"); ok {
		t.Errorf("the alarm stands a day after: %+v", b.Engine.Alarms())
	}
}

// A-4080: an open candidate read from disk has only the wall clock for its age. A clock stepped two years
// forward and a restart of the core, with the boot's clock not yet checked, must not expire it: the guard's hold
// is stored and the candidate asks it. Controls: the same restart once the boot's clock is checked expires it, as
// the retention says, and an honest clock does not expire a fresh one.
func TestCandidateFromDiskIsNotExpiredByAStepAndARestart(t *testing.T) {
	for _, c := range []struct {
		name    string
		trusted bool
		kept    bool
	}{
		{"the boot's clock is not checked", false, true},
		{"control: the boot's clock is checked", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var trusted bool
			store := t.TempDir() + "/clockguard.json"
			var b *testbox.Box
			mk := func() *clockguard.Guard {
				g := clockguard.New(b.Clock.Now, b.Clock.Elapsed)
				g.SetBootClock(func() (string, float64, bool) { return "", 0, false })
				g.SetTrust(func() bool { return trusted })
				g.SetStore(store)
				return g
			}
			b = testbox.New(t)
			g1 := mk()
			b.Engine.Close()
			b.Options.ClockGuard = g1
			b.Start()
			a := b.Session("alice")
			cand := b.Candidate(a)
			b.Engine.Tick(bg)
			trusted = true // the operator set the clock, which marks it checked
			b.Clock.Step(2 * 365 * 24 * time.Hour)
			b.Engine.Tick(bg)
			trusted = c.trusted // reboot: the mark is gone
			// A restart of the core: a new guard on the same store, and the candidate read from disk.
			b.Engine.Close()
			b.Options.ClockGuard = mk()
			b.Start()
			b.Engine.Tick(bg)
			kept := len(b.Engine.Candidates(a)) == 1
			if kept != c.kept {
				t.Errorf("candidate %s kept=%v, want %v", cand, kept, c.kept)
			}
			if c.kept {
				b.Engine.Tick(bg)
				if al, ok := engineAlarm(b.Engine, "retention-held"); !ok || !strings.Contains(al.Detail, "candidates") {
					t.Errorf("no alarm naming the candidates: %+v", b.Engine.Alarms())
				}
			}
		})
	}
}
