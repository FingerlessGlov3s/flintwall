package commit_test

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
)

func churnAlarmOf(e *commit.Engine, kind string) (commit.Alarm, bool) {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

// An alert whose detail carries a reading ("63 C, at or above 60 C") changes every pass. It must be
// the same alarm each time: its detail moves, its time stays, and only the start is audited. The
// control: a kind that stops and starts again is a clear and a raise, two entries, and a new time.
// T-HEALTH-3.
func TestAlertDetailChangeIsInPlace(t *testing.T) {
	s := &alerting{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	reconcile := func() {
		t.Helper()
		if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	count := func(event string) int {
		n := 0
		for _, e := range b.Audit() {
			if e.Event == event {
				n++
			}
		}
		return n
	}
	s.alert.Store(&recon.Alert{Kind: "zz-temp:S1", Detail: "63 C, at or above 60 C"})
	reconcile()
	first, _ := churnAlarmOf(b.Engine, "zz-temp:S1")
	for i, d := range []string{"64 C, at or above 60 C", "65 C, at or above 60 C", "61 C, at or above 60 C"} {
		b.Clock.Advance(time.Minute)
		s.alert.Store(&recon.Alert{Kind: "zz-temp:S1", Detail: d})
		reconcile()
		a, ok := churnAlarmOf(b.Engine, "zz-temp:S1")
		if !ok || a.Detail != d {
			t.Fatalf("reading %d: %+v", i, a)
		}
		if !a.Time.Equal(first.Time) {
			t.Errorf("reading %d moved the time from %v to %v", i, first.Time, a.Time)
		}
	}
	if raised, cleared := count("alarm.raised"), count("alarm.cleared"); raised != 1 || cleared != 0 {
		t.Errorf("three new readings wrote %d raises and %d clears, want 1 and 0", raised, cleared)
	}
	// Control: it stops and starts: a clear, a raise, and a new time.
	s.alert.Store(nil)
	reconcile()
	b.Clock.Advance(time.Minute)
	s.alert.Store(&recon.Alert{Kind: "zz-temp:S1", Detail: "70 C, at or above 60 C"})
	reconcile()
	again, _ := churnAlarmOf(b.Engine, "zz-temp:S1")
	if raised, cleared := count("alarm.raised"), count("alarm.cleared"); raised != 2 || cleared != 1 || !again.Time.After(first.Time) {
		t.Errorf("control: %d raises, %d clears, time %v then %v", raised, cleared, first.Time, again.Time)
	}
}

// A-1417: an alert that holds a family keeps the family's alarms raised, marked not read since
// the first pass that could not read them, and a pass that reads them again takes the mark off. The
// control: with no hold, the same silence clears.
func TestHoldKeepsAlarmsAndMarksThem(t *testing.T) {
	s := &alerting{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	reconcile := func() {
		t.Helper()
		if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	s.alert.Store(&recon.Alert{Kind: "disk-pool:x", Detail: "x is DEGRADED"})
	reconcile()
	b.Clock.Advance(time.Minute)
	held := b.Clock.Now()
	s.alert.Store(&recon.Alert{Kind: "disk-zpool-unreadable", Detail: "no answer", Hold: []string{"disk-pool:"}})
	reconcile()
	a, ok := churnAlarmOf(b.Engine, "disk-pool:x")
	if !ok || !a.NotReadSince.Equal(held) || a.Detail != "x is DEGRADED" {
		t.Fatalf("held: %+v", a)
	}
	b.Clock.Advance(time.Minute)
	reconcile()
	if a, _ := churnAlarmOf(b.Engine, "disk-pool:x"); !a.NotReadSince.Equal(held) {
		t.Errorf("a second pass moved the mark to %v", a.NotReadSince)
	}
	// Read again: the mark goes.
	s.alert.Store(&recon.Alert{Kind: "disk-pool:x", Detail: "x is DEGRADED"})
	reconcile()
	if a, _ := churnAlarmOf(b.Engine, "disk-pool:x"); !a.NotReadSince.IsZero() {
		t.Errorf("read again and still marked: %+v", a)
	}
	if _, ok := churnAlarmOf(b.Engine, "disk-zpool-unreadable"); ok {
		t.Error("the unreadable alarm stayed after it was read")
	}
	// Control: silence with no hold clears.
	s.alert.Store(nil)
	reconcile()
	if _, ok := churnAlarmOf(b.Engine, "disk-pool:x"); ok {
		t.Error("control: silence did not clear")
	}
}
