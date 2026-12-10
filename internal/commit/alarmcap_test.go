package commit_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// many is a subsystem that reports as many alerts of one kind as it is told, and one of another.
type many struct{ n atomic.Int64 }

func (*many) Name() string                                      { return "many" }
func (*many) DependsOn() []string                               { return nil }
func (*many) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*many) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*many) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*many) Check(context.Context, []recon.Op) error           { return nil }
func (*many) Apply(context.Context, []recon.Op) error           { return nil }
func (*many) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (s *many) Alerts(context.Context, recon.State) []recon.Alert {
	out := []recon.Alert{{Kind: "zz-other:a", Detail: "one"}}
	for i := 0; i < int(s.n.Load()); i++ {
		out = append(out, recon.Alert{Kind: fmt.Sprintf("zz-flood:host%03d", i), Detail: "a name a host chose"})
	}
	return out
}

// A family of alarms named by what a host chose is held to a cap, with one alarm that says how many
// were left out. The other family beside it is the control, and under the cap nothing is
// capped.
func TestAlarmsOfOneFamilyAreCapped(t *testing.T) {
	s := &many{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	count := func(prefix string) int {
		n := 0
		for _, a := range b.Engine.Alarms() {
			if strings.HasPrefix(a.Kind, prefix) {
				n++
			}
		}
		return n
	}
	s.n.Store(100)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if got := count("zz-flood:"); got != commit.MaxAlarmsPerPrefix {
		t.Errorf("%d alarms of the flood family, want %d", got, commit.MaxAlarmsPerPrefix)
	}
	if count("zz-other:") != 1 {
		t.Error("the other family lost its alarm")
	}
	if a, ok := churnAlarmOf(b.Engine, "alarm-capped:zz-flood"); !ok || !strings.Contains(a.Detail, "100 alarms") {
		t.Errorf("nothing says alarms were left out: %v", b.Engine.Alarms())
	}
	raised := 0
	for _, e := range b.Audit() {
		if e.Event == "alarm.raised" {
			raised++
		}
	}
	if raised > commit.MaxAlarmsPerPrefix+3 {
		t.Errorf("%d raises in the audit log for a flood of 100", raised)
	}
	s.n.Store(5)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if count("alarm-capped:") != 0 || count("zz-flood:") != 5 {
		t.Errorf("under the cap: %d capped alarms, %d of the family", count("alarm-capped:"), count("zz-flood:"))
	}
}

// namedMany reports one alert for each name it is given.
type namedMany struct {
	many
	names atomic.Pointer[[]string]
}

func (s *namedMany) Alerts(context.Context, recon.State) []recon.Alert {
	var out []recon.Alert
	if n := s.names.Load(); n != nil {
		for _, name := range *n {
			out = append(out, recon.Alert{Kind: "zz-flood:" + name, Detail: "a name a host chose"})
		}
	}
	return out
}

// With the family at its cap, a 33rd name that sorts first must not clear an alarm whose
// condition stands. The alarms already raised keep their places; the new one is left out and counted.
// The control is the audit log: it holds no clear for a condition that did not end.
func TestACapDoesNotClearAnAlarmThatStands(t *testing.T) {
	s := &namedMany{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	var names []string
	for i := 0; i < commit.MaxAlarmsPerPrefix; i++ {
		names = append(names, fmt.Sprintf("host%03d", i))
	}
	s.names.Store(&names)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	cleared := func() int {
		n := 0
		for _, e := range b.Audit() {
			if e.Event == "alarm.cleared" {
				n++
			}
		}
		return n
	}
	before := cleared()
	more := append([]string{"aaa-first"}, names...)
	s.names.Store(&more)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if _, ok := churnAlarmOf(b.Engine, "zz-flood:"+n); !ok {
			t.Errorf("the alarm for %s, whose condition stands, was cleared", n)
		}
	}
	if _, ok := churnAlarmOf(b.Engine, "zz-flood:aaa-first"); ok {
		t.Error("the 33rd name was raised past the cap")
	}
	if a, ok := churnAlarmOf(b.Engine, "alarm-capped:zz-flood"); !ok || !strings.Contains(a.Detail, "33 alarms") {
		t.Errorf("nothing says one was left out: %v", b.Engine.Alarms())
	}
	if d := cleared() - before; d != 0 {
		t.Errorf("%d clears in the audit log for conditions that did not end", d)
	}
	// The condition that ended is cleared (the positive control).
	less := names[1:]
	s.names.Store(&less)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if _, ok := churnAlarmOf(b.Engine, "zz-flood:host000"); ok {
		t.Error("an alarm whose condition ended stayed")
	}
}

// scripted reports what it is told on each pass.
type scripted struct {
	many
	alerts atomic.Pointer[[]recon.Alert]
}

func (s *scripted) Alerts(context.Context, recon.State) []recon.Alert {
	if a := s.alerts.Load(); a != nil {
		return *a
	}
	return nil
}

// A source that could not be read says so with an alert that has no kind and holds a prefix: the alarms it
// raised before stay, marked as not read since, and are not cleared and raised again. The control is a pass that reads
// and reports nothing: the alarm clears then. A-3959: control characters in an alarm's detail are escaped
// by the core before the text is stored, sent or audited.
// T-STATUS-3.
func TestAHoldOnlyAlertKeepsWhatStandsAndDetailIsCleaned(t *testing.T) {
	s := &scripted{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	run := func(a ...recon.Alert) {
		t.Helper()
		s.alerts.Store(&a)
		if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	run(recon.Alert{Kind: "zz-held:a", Detail: "the CA said \x1b[31mred\x1b[0m\r\x07"})
	a, ok := churnAlarmOf(b.Engine, "zz-held:a")
	if !ok {
		t.Fatal("not raised")
	}
	if strings.ContainsAny(a.Detail, "\x1b\r\x07") {
		t.Errorf("the detail carries control characters: %q", a.Detail)
	}
	if !strings.Contains(a.Detail, "the CA said") {
		t.Errorf("the text was lost: %q", a.Detail)
	}
	before := len(b.Audit())
	run(recon.HoldOnly("zz-held:"))
	a, ok = churnAlarmOf(b.Engine, "zz-held:a")
	if !ok || a.NotReadSince.IsZero() {
		t.Fatalf("a hold-only alert did not keep the alarm as not read: %+v %v", a, ok)
	}
	if _, bad := churnAlarmOf(b.Engine, ""); bad {
		t.Error("an alert with no kind raised an alarm of its own")
	}
	for _, e := range b.Audit()[before:] {
		if e.Event == "alarm.cleared" {
			t.Errorf("a held alarm was cleared: %+v", e)
		}
	}
	run()
	if _, ok := churnAlarmOf(b.Engine, "zz-held:a"); ok {
		t.Error("a pass that read and reported nothing left the alarm")
	}
}
