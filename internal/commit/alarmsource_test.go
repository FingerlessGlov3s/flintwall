package commit_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// alerting is a subsystem that reports whatever alert it was last told to.
type alerting struct{ alert atomic.Pointer[recon.Alert] }

func (*alerting) Name() string                                      { return "alerting" }
func (*alerting) DependsOn() []string                               { return nil }
func (*alerting) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*alerting) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*alerting) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*alerting) Check(context.Context, []recon.Op) error           { return nil }
func (*alerting) Apply(context.Context, []recon.Op) error           { return nil }
func (*alerting) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (s *alerting) Alerts(context.Context, recon.State) []recon.Alert {
	if a := s.alert.Load(); a != nil {
		return []recon.Alert{*a}
	}
	return nil
}

// An alarm a subsystem raised from its alerts clears when it stops reporting it, whatever
// its kind is called: no list of kind prefixes to keep up. The engine's own alarm of the same pass
// is the control, and stays.
func TestSubsystemAlertClearsWhateverItsKind(t *testing.T) {
	s := &alerting{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	s.alert.Store(&recon.Alert{Kind: "zz-brand-new-kind", Detail: "it is wrong"})
	commit.RaiseAlarmForTest(b.Engine, "managed", "the engine's own")
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if !alarmWith(b.Engine, "zz-brand-new-kind", "it is wrong") {
		t.Fatalf("the alert did not raise an alarm: %v", b.Engine.Alarms())
	}
	// It survives a restart, still known as the subsystem's.
	b.Restart()
	s.alert.Store(nil)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if hasAlarm(b.Engine, "zz-brand-new-kind") {
		t.Errorf("the alarm stayed after the subsystem stopped reporting it: %v", b.Engine.Alarms())
	}
	if !hasAlarm(b.Engine, "managed") {
		t.Error("control: the engine's own alarm was cleared by a subsystem pass")
	}
}

func alarmWith(e *commit.Engine, kind, detail string) bool {
	for _, a := range e.Alarms() {
		if a.Kind == kind && a.Detail == detail {
			return true
		}
	}
	return false
}

// A-1415: an alarm kind whose detail changes every time is one alarm with the newest detail,
// not one a pass for ever. A different kind is not touched.
func TestAlarmsAreOnePerKind(t *testing.T) {
	b := testbox.New(t)
	commit.RaiseAlarmForTest(b.Engine, "managed", "a different problem")
	for i := 0; i < 100; i++ {
		commit.RaiseAlarmForTest(b.Engine, "reconcile", fmt.Sprintf("compile: took %dms", i))
	}
	n := 0
	for _, a := range b.Engine.Alarms() {
		if a.Kind == "reconcile" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d reconcile alarms after 100 different details, want 1", n)
	}
	if !alarmWith(b.Engine, "reconcile", "compile: took 99ms") {
		t.Error("the newest detail was dropped")
	}
	if !hasAlarm(b.Engine, "managed") {
		t.Error("control: another kind's alarm was dropped")
	}
}

func sevAlarmOf(e *commit.Engine, kind string) (commit.Alarm, bool) {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

// A-1397: an alert may carry a severity. The same alert at a new severity is the same alarm, eased or
// escalated in place: its time stays, a second alarm is not added, and the change is in the audit
// log once. An alert that says nothing leaves the severity empty, which /system/health reads as
// error. Controls: the same severity again changes nothing and audits nothing.
func TestAlertSeverityEscalatesInPlace(t *testing.T) {
	s := &alerting{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	reconcile := func() {
		t.Helper()
		if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	auditCount := func() int {
		n := 0
		for _, e := range b.Audit() {
			if e.Event == "alarm.severity" {
				n++
			}
		}
		return n
	}
	s.alert.Store(&recon.Alert{Kind: "update-security", Detail: "1.0.1 is a security release", Severity: "warning"})
	reconcile()
	a, ok := sevAlarmOf(b.Engine, "update-security")
	if !ok || a.Severity != "warning" {
		t.Fatalf("raised: %+v", a)
	}
	raised := a.Time
	b.Clock.Advance(time.Hour)
	reconcile()
	if n := auditCount(); n != 0 {
		t.Errorf("control: the same severity audited %d changes", n)
	}
	s.alert.Store(&recon.Alert{Kind: "update-security", Detail: "1.0.1 is a security release", Severity: "error"})
	reconcile()
	a, _ = sevAlarmOf(b.Engine, "update-security")
	count := 0
	for _, x := range b.Engine.Alarms() {
		if x.Kind == "update-security" {
			count++
		}
	}
	if a.Severity != "error" || count != 1 || !a.Time.Equal(raised) || !a.Subsystem {
		t.Errorf("escalated: %+v, %d alarms", a, count)
	}
	if n := auditCount(); n != 1 {
		t.Errorf("the escalation was audited %d times", n)
	}
	reconcile()
	if n := auditCount(); n != 1 {
		t.Errorf("a second pass audited it again: %d", n)
	}
	// Eased back, and kept through a restart.
	s.alert.Store(&recon.Alert{Kind: "update-security", Detail: "1.0.1 is a security release", Severity: "warning"})
	reconcile()
	b.Restart()
	if a, _ := sevAlarmOf(b.Engine, "update-security"); a.Severity != "warning" {
		t.Errorf("after a restart: %+v", a)
	}
	// An alert with no severity leaves it empty.
	s.alert.Store(&recon.Alert{Kind: "zz-plain", Detail: "no severity"})
	reconcile()
	if a, ok := sevAlarmOf(b.Engine, "zz-plain"); !ok || a.Severity != "" {
		t.Errorf("an alert with no severity: %+v", a)
	}
}
