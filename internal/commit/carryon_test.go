package commit_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// chainSub is a subsystem of its own state with its own dependencies, that the test can make fail.
type chainSub struct {
	name    string
	deps    []string
	fail    bool
	applied bool
	tries   int
	// destroys is what its op destroys in another subsystem.
	destroys []recon.Ref
}

func (s *chainSub) Name() string                                   { return s.name }
func (s *chainSub) DependsOn() []string                            { return s.deps }
func (s *chainSub) Desired(*schema.Effective) (recon.State, error) { return true, nil }
func (s *chainSub) Actual(context.Context) (recon.State, error)    { return s.applied, nil }
func (s *chainSub) Check(context.Context, []recon.Op) error        { return nil }
func (s *chainSub) Verify(context.Context, recon.State) []recon.Drift {
	if !s.applied {
		return []recon.Drift{{Object: s.name, Want: "up", Got: "down"}}
	}
	return nil
}
func (s *chainSub) Plan(_, actual recon.State) []recon.Op {
	if a, _ := actual.(bool); a {
		return nil
	}
	return []recon.Op{{Kind: "start", Object: s.name, Impact: schema.Live, Destroys: s.destroys}}
}
func (s *chainSub) Apply(context.Context, []recon.Op) error {
	s.tries++
	if s.fail {
		return errors.New(s.name + " refused its configuration")
	}
	s.applied = true
	return nil
}

// chainBox has three: stub-a, stub-b that depends on it, and stub-c that doesn't, after stub-a in the
// order so a pass that stopped at stub-a's failure would never reach it.
func chainBox(t *testing.T) (*testbox.Box, commit.Actor, *chainSub, *chainSub, *chainSub) {
	t.Helper()
	a := &chainSub{name: "stub-a", deps: []string{"fake-link"}}
	b := &chainSub{name: "stub-b", deps: []string{"stub-a"}}
	c := &chainSub{name: "stub-c", deps: []string{"fake-link"}}
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{a, b, c}})
	order := box.Graph.Order()
	if idx(order, "stub-a") > idx(order, "stub-c") {
		t.Fatalf("the test needs stub-a ahead of stub-c: %v", order)
	}
	actor := box.Session("alice")
	box.Base(actor)
	if !a.applied || !b.applied || !c.applied {
		t.Fatal("not applied")
	}
	return box, actor, a, b, c
}

func idx(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func reconcileAlarm(b *testbox.Box) (string, bool) {
	for _, a := range b.Engine.Alarms() {
		if a.Kind == "reconcile" {
			return a.Detail, true
		}
	}
	return "", false
}

// A reconcile pass carries on past a failed subsystem: its dependent is skipped, the independent one
// is repaired, and the alarm says the failure and the skip. The control is the same pass with nothing
// failing, which repairs all three and clears the alarm.
func TestAReconcileCarriesOnPastAFailedSubsystem(t *testing.T) {
	box, _, a, b, c := chainBox(t)
	a.applied, b.applied, c.applied, a.fail = false, false, false, true
	res, err := box.Engine.Reconcile(bg, "test")
	if err == nil {
		t.Fatal("a failed subsystem passed the reconcile")
	}
	if !c.applied {
		t.Error("the independent subsystem wasn't repaired")
	}
	if b.applied || b.tries > 1 {
		t.Errorf("the dependent ran after what it depends on failed: tries %d", b.tries)
	}
	detail, ok := reconcileAlarm(box)
	if !ok {
		t.Fatal("no reconcile alarm")
	}
	for _, want := range []string{"stub-a refused its configuration", "stub-b skipped 1 change", "it follows stub-a, which failed"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the alarm doesn't say %q: %s", want, detail)
		}
	}
	if strings.Contains(detail, "stub-c") {
		t.Errorf("the alarm names what was repaired: %s", detail)
	}
	if len(res.Failed) != 1 || len(res.Skipped) != 1 || res.Skipped[0].Subsystem != "stub-b" || res.Skipped[0].Because != "stub-a" {
		t.Errorf("result: failed %v, skipped %+v", res.Failed, res.Skipped)
	}
	// Nothing silent: the skipped one's drift is still reported.
	if !strings.Contains(driftOwners(res.Drift), "stub-b") {
		t.Errorf("the skipped subsystem's drift isn't reported: %v", res.Drift)
	}
	if strings.Contains(alarmKinds(box), "failsafe") {
		t.Error("a reconcile failure went to the failsafe state")
	}
	// The control: once it applies, all three are put right and the alarm goes.
	a.fail = false
	if _, err := box.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if !a.applied || !b.applied {
		t.Error("not repaired once the failure went")
	}
	if _, ok := reconcileAlarm(box); ok {
		t.Error("the alarm stayed")
	}
}

func driftOwners(d []recon.Drift) string {
	var s []string
	for _, x := range d {
		s = append(s, x.Subsystem)
	}
	return strings.Join(s, " ")
}

// A commit still stops at its first failure and reverts: stub-c, after stub-a in the order, is never
// tried. This is the same failure the reconcile carries on past, so the two differ only in the mode.
func TestACommitStillStopsAtTheFirstFailure(t *testing.T) {
	box, actor, a, _, c := chainBox(t)
	a.applied, c.applied, a.fail = false, false, true
	triesBefore := c.tries
	cand := box.Candidate(actor)
	box.Set(actor, cand, fake.Link.Path, "wan0", testbox.F{"mtu": num(1400)})
	rep := box.Commit(actor, cand)
	if rep.Status == commit.StatusApplied {
		t.Fatalf("status %s", rep.Status)
	}
	if rep.Failed == nil || rep.Failed.Subsystem != "stub-a" {
		t.Errorf("failed: %+v", rep.Failed)
	}
	if c.tries != triesBefore {
		t.Errorf("a commit carried on past stub-a's failure to stub-c (%d tries)", c.tries-triesBefore)
	}
	if got := mtuOf(t, box, "wan0"); got == "1400" {
		t.Error("the commit's change stayed")
	}
}

// A subsystem held closed that a pass skips was never tried, so it is still held closed and its alarm
// stays. The control is the pass after, in which it is tried and applies, and the alarm goes.
func TestASkippedSubsystemHeldClosedStaysSo(t *testing.T) {
	alone := &stubSub{name: "stub-alone", alone: true}
	a := &chainSub{name: "stub-a", deps: []string{"fake-link"}, destroys: []recon.Ref{{Subsystem: "stub-alone", Object: "manager"}}}
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{alone, a}})
	box.Base(box.Session("alice"))
	alone.applied, alone.fail = false, true
	if _, err := box.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(alarmKinds(box), "held-closed:stub-alone") {
		t.Fatalf("not held closed: %s", alarmKinds(box))
	}
	// stub-a fails, and its op destroys something in stub-alone, so stub-alone is skipped.
	alone.fail, a.applied, a.fail = false, false, true
	res, err := box.Engine.Reconcile(bg, "test")
	if err == nil || len(res.Skipped) == 0 || res.Skipped[0].Subsystem != "stub-alone" {
		t.Fatalf("stub-alone wasn't skipped: %v, %+v", err, res)
	}
	if alone.applied {
		t.Fatal("stub-alone ran")
	}
	if !strings.Contains(alarmKinds(box), "held-closed:stub-alone") {
		t.Errorf("the skip cleared the held-closed alarm: %s", alarmKinds(box))
	}
	a.fail = false
	if _, err := box.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if !alone.applied || strings.Contains(alarmKinds(box), "held-closed") {
		t.Errorf("the control: applied %v, alarms %s", alone.applied, alarmKinds(box))
	}
}
