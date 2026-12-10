package commit_test

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// leaver is a subsystem with a failsafe state that has to be undone, as HA's fault of every instance
// is: it counts what the engine tells it.
type leaver struct{ in, left int }

func (l *leaver) Name() string                                      { return "leaver" }
func (l *leaver) DependsOn() []string                               { return nil }
func (l *leaver) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (l *leaver) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (l *leaver) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (l *leaver) Check(context.Context, []recon.Op) error           { return nil }
func (l *leaver) Apply(context.Context, []recon.Op) error           { return nil }
func (l *leaver) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (l *leaver) Failsafe(context.Context) error                    { l.in++; return nil }
func (l *leaver) LeaveFailsafe(context.Context)                     { l.left++ }

// A-4061: a subsystem whose failsafe state outlives the failsafe table is told when the box
// leaves it, by the operator's commit that clears the alarm, and InFailsafe follows the alarm. The
// control: while the box is in the failsafe state it is not told it left, and a tick does not tell it.
func TestTheEngineSaysWhenTheBoxLeavesTheFailsafeState(t *testing.T) {
	l := &leaver{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{l}})
	a := b.Session("alice")
	b.Base(a)
	if b.Engine.InFailsafe() {
		t.Fatal("in the failsafe state before anything failed")
	}
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0"})
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if l.in != 1 || !b.Engine.InFailsafe() {
		t.Fatalf("the failsafe loaded %d times, InFailsafe %v", l.in, b.Engine.InFailsafe())
	}
	left := l.left
	b.Clock.Advance(time.Minute)
	b.Engine.Tick(bg)
	if l.left != left {
		t.Fatalf("told it left while the failsafe stands: %d", l.left-left)
	}
	other := b.Session("bob")
	c := b.Candidate(other)
	b.Set(other, c, fake.Daemon.Path, "", testbox.F{"timeout": "1m"})
	b.MustApply(other, c)
	if b.Engine.InFailsafe() || l.left != left+1 {
		t.Fatalf("after the commit that leaves it: InFailsafe %v, told %d times", b.Engine.InFailsafe(), l.left-left)
	}
}
