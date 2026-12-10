package commit_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// stubSub is a subsystem of its own state that the test can make fail: alone, it stands for the
// containers (M13-8); not alone, for the firewall or any other whose failure is the whole box's.
type stubSub struct {
	name      string
	alone     bool
	fail      bool
	applied   bool
	held      int
	failsafes int
	// failsafeErr is what its failsafe returns.
	failsafeErr error
	// drift is must-hold drift Verify reports.
	drift bool
	// boots is whether each Apply came in the core's boot.
	boots []bool
}

func (s *stubSub) Name() string                                   { return s.name }
func (s *stubSub) DependsOn() []string                            { return []string{"fake-link"} }
func (s *stubSub) Desired(*schema.Effective) (recon.State, error) { return true, nil }
func (s *stubSub) Actual(context.Context) (recon.State, error)    { return s.applied, nil }
func (s *stubSub) Check(context.Context, []recon.Op) error        { return nil }
func (s *stubSub) Verify(context.Context, recon.State) []recon.Drift {
	if s.drift {
		return []recon.Drift{{Object: s.name, Want: "up", Got: "down", MustHold: true}}
	}
	return nil
}
func (s *stubSub) FailsAlone() bool               { return s.alone }
func (s *stubSub) Failsafe(context.Context) error { s.failsafes++; return s.failsafeErr }
func (s *stubSub) HoldClosed(context.Context) error {
	s.held++
	s.applied = false
	return nil
}

func (s *stubSub) Plan(desired, actual recon.State) []recon.Op {
	if a, _ := actual.(bool); a {
		return nil
	}
	return []recon.Op{{Kind: "start", Object: s.name, Impact: schema.Live}}
}

func (s *stubSub) Apply(ctx context.Context, _ []recon.Op) error {
	s.boots = append(s.boots, recon.IsBoot(ctx))
	if s.fail {
		return errors.New(s.name + " won't start")
	}
	s.applied = true
	return nil
}

// aloneBox has the fake subsystems, one that fails alone and one that doesn't, applied once.
func aloneBox(t *testing.T) (*testbox.Box, commit.Actor, *stubSub, *stubSub) {
	t.Helper()
	alone := &stubSub{name: "stub-alone", alone: true}
	whole := &stubSub{name: "stub-whole"}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{alone, whole}})
	a := b.Session("alice")
	b.Base(a)
	if !alone.applied || !whole.applied {
		t.Fatalf("not applied: %+v %+v", alone, whole)
	}
	return b, a, alone, whole
}

func alarmKinds(b *testbox.Box) string {
	var k []string
	for _, a := range b.Engine.Alarms() {
		k = append(k, a.Kind)
	}
	return strings.Join(k, " ")
}

func restored(t *testing.T, b *testbox.Box) {
	t.Helper()
	for _, key := range []string{"link/wan0", "tunnel/tun0"} {
		if _, ok := b.Kernel.Object(key); !ok {
			t.Errorf("%s wasn't restored: %v", key, b.Kernel.Dump())
		}
	}
}

// A subsystem that fails alone and fails at boot is held closed with an alarm, and the rest of the box
// is restored: no failsafe state, so the firewall keeps forwarding (M13-8). The control, a failing
// subsystem that doesn't fail alone, is the next test.
func TestAFailureAloneAtBootLeavesTheRestUp(t *testing.T) {
	b, _, alone, whole := aloneBox(t)
	alone.fail, alone.applied, whole.applied = true, false, false
	b.PowerCycle()
	restored(t, b)
	kinds := alarmKinds(b)
	if strings.Contains(kinds, "failsafe") || whole.failsafes != 0 {
		t.Fatalf("the box went to its failsafe state for a subsystem that fails alone: %s, %d", kinds, whole.failsafes)
	}
	if !whole.applied {
		t.Error("the other subsystem wasn't restored")
	}
	if !strings.Contains(kinds, "held-closed:stub-alone") || alone.held == 0 {
		t.Fatalf("not held closed, or no alarm: %s, held %d", kinds, alone.held)
	}
	if !b.HasAudit("restore.held-closed") {
		t.Error("not audited")
	}
	// Once whatever stopped it has gone, a reconcile brings it back and the alarm goes.
	alone.fail = false
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if !alone.applied || strings.Contains(alarmKinds(b), "held-closed") {
		t.Errorf("not back after a reconcile: applied %v, alarms %s", alone.applied, alarmKinds(b))
	}
}

// The control: the same failure in a subsystem that doesn't fail alone, the firewall or any other, is
// still the whole box's failsafe state.
func TestAFailureNotAloneAtBootIsStillFailsafe(t *testing.T) {
	b, _, alone, whole := aloneBox(t)
	whole.fail, alone.applied, whole.applied = true, false, false
	b.PowerCycle()
	if kinds := alarmKinds(b); !strings.Contains(kinds, "failsafe") || whole.failsafes == 0 {
		t.Fatalf("a failure that isn't alone didn't go to the failsafe state: %s, %d", kinds, whole.failsafes)
	}
	if strings.Contains(alarmKinds(b), "held-closed") {
		t.Errorf("held closed, when it should be failsafe: %s", alarmKinds(b))
	}
	// And one that says it doesn't fail alone, though it could, is whole-box too.
	b2, _, alone2, _ := aloneBox(t)
	alone2.alone, alone2.fail, alone2.applied = false, true, false
	b2.PowerCycle()
	if kinds := alarmKinds(b2); !strings.Contains(kinds, "failsafe") {
		t.Fatalf("FailsAlone false must be whole-box: %s", kinds)
	}
}

// A commit's apply still fails, and reverts, on a subsystem that fails alone. The revert's restore then
// holds it closed rather than going to the failsafe state.
func TestACommitStillRevertsOnAFailureAlone(t *testing.T) {
	b, a, alone, _ := aloneBox(t)
	alone.fail, alone.applied = true, false
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", testbox.F{"mtu": num(1400)})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusReverted {
		t.Fatalf("status %s, failed %+v", rep.Status, rep.Failed)
	}
	if got := mtuOf(t, b, "wan0"); got == "1400" {
		t.Error("the commit's change stayed")
	}
	kinds := alarmKinds(b)
	if strings.Contains(kinds, "failsafe") || !strings.Contains(kinds, "held-closed:stub-alone") {
		t.Errorf("the revert should hold it closed, not go to failsafe: %s", kinds)
	}
	// A commit that applies it whole clears the alarm.
	alone.fail = false
	c = b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", testbox.F{"mtu": num(1300)})
	b.MustApply(a, c)
	if strings.Contains(alarmKinds(b), "held-closed") {
		t.Errorf("the alarm stayed after a commit applied it: %s", alarmKinds(b))
	}
}

// A reconcile holds closed what fails alone too, and still puts right what comes after it in the
// order (stub-whole follows stub-alone); the control is the same pass with nothing failing.
func TestAReconcilePutsTheRestRightPastAFailureAlone(t *testing.T) {
	b, _, alone, whole := aloneBox(t)
	if got := b.Graph.Order(); slices.Index(got, "stub-alone") > slices.Index(got, "stub-whole") {
		t.Fatalf("the test needs stub-alone first: %v", got)
	}
	whole.applied, alone.applied, alone.fail = false, false, true
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatalf("a failure alone failed the reconcile: %v", err)
	}
	if !whole.applied {
		t.Error("what came after the failure alone wasn't put right")
	}
	if !strings.Contains(alarmKinds(b), "held-closed:stub-alone") || alone.held == 0 {
		t.Errorf("not held closed: %s", alarmKinds(b))
	}
	// The control: whole fails in the same pass, and the reconcile fails.
	whole.applied, whole.fail = false, true
	if _, err := b.Engine.Reconcile(bg, "test"); err == nil {
		t.Error("a failure not alone passed the reconcile")
	}
}

// Must-hold drift in what fails alone holds it closed at a restore, as a failed apply does; in what
// doesn't, it's the failsafe state, which is the control.
func TestMustHoldDriftAloneAtBoot(t *testing.T) {
	b, _, alone, whole := aloneBox(t)
	alone.drift = true
	b.PowerCycle()
	if kinds := alarmKinds(b); strings.Contains(kinds, "failsafe") || !strings.Contains(kinds, "held-closed:stub-alone") {
		t.Errorf("drift alone: %s", kinds)
	}
	alone.drift, whole.drift = false, true
	b.PowerCycle()
	if kinds := alarmKinds(b); !strings.Contains(kinds, "failsafe") {
		t.Errorf("drift not alone: %s", kinds)
	}
}
