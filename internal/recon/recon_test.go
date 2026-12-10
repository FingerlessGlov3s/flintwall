package recon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// stub is the smallest possible subsystem, recording what the framework does to it.
type stub struct {
	name  string
	deps  []string
	ops   []Op
	calls *[]string
	fail  string
}

func (s *stub) Name() string                             { return s.name }
func (s *stub) DependsOn() []string                      { return s.deps }
func (s *stub) Desired(*schema.Effective) (State, error) { return nil, nil }
func (s *stub) Actual(context.Context) (State, error)    { return nil, nil }
func (s *stub) Plan(State, State) []Op                   { return s.ops }
func (s *stub) Verify(context.Context, State) []Drift    { return nil }
func (s *stub) Check(context.Context, []Op) error {
	*s.calls = append(*s.calls, "check "+s.name)
	return nil
}
func (s *stub) Apply(_ context.Context, ops []Op) error {
	for _, op := range ops {
		*s.calls = append(*s.calls, op.Kind+" "+op.Object)
	}
	if s.fail != "" {
		return errors.New(s.fail)
	}
	return nil
}

func TestGraphOrderIsDeterministicAndRespectsDependencies(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "routes", deps: []string{"tunnels"}, calls: &calls},
		&stub{name: "firewall", calls: &calls},
		&stub{name: "tunnels", deps: []string{"links", "firewall"}, calls: &calls},
		&stub{name: "links", deps: []string{"firewall"}, calls: &calls},
		&stub{name: "daemon", deps: []string{"routes"}, calls: &calls},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"firewall", "links", "tunnels", "routes", "daemon"}
	if got := g.Order(); !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

type preceder struct {
	stub
	before []string
}

func (p *preceder) Before() []string { return p.before }

// What says it comes before another does, whatever their names, and however they're listed.
func TestGraphPrecederGoesAhead(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "links", calls: &calls},
		&stub{name: "addresses", deps: []string{"links"}, calls: &calls},
		&preceder{stub: stub{name: "zfirewall", calls: &calls}, before: []string{"links", "addresses", "not-here"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"zfirewall", "links", "addresses"}
	if got := g.Order(); !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

func TestGraphRefusesBadDeclarations(t *testing.T) {
	var calls []string
	cases := []struct {
		name string
		subs []Subsystem
		want string
	}{
		{"cycle", []Subsystem{&stub{name: "a", deps: []string{"b"}, calls: &calls}, &stub{name: "b", deps: []string{"a"}, calls: &calls}}, "cycle"},
		{"self", []Subsystem{&stub{name: "a", deps: []string{"a"}, calls: &calls}}, "cycle"},
		{"unknown", []Subsystem{&stub{name: "a", deps: []string{"nope"}, calls: &calls}}, "unknown"},
		{"twice", []Subsystem{&stub{name: "a", calls: &calls}, &stub{name: "a", calls: &calls}}, "twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := NewGraph(c.subs...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error about %s: %v", c.want, err)
			}
		})
	}
}

// R-01: a subsystem with nothing to do isn't called at all.
func TestUntouchedSubsystemsAreNotCalled(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "a", calls: &calls},
		&stub{name: "b", deps: []string{"a"}, calls: &calls, ops: []Op{{Kind: "create", Object: "b1"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	p := g.MakePlan(States{}, States{})
	if len(p.Steps) != 1 || p.Steps[0].Subsystem != "b" {
		t.Fatalf("%+v", p)
	}
	if err := g.Check(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(context.Background(), p, nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"check b", "create b1"}; !slices.Equal(calls, want) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
}

// Created in dependency order, removed in reverse, and the new in place before the old
// goes.
func TestApplyForwardThenReverse(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "a", calls: &calls, ops: []Op{{Kind: "create", Object: "a1"}, {Kind: "delete", Object: "a2", Remove: true}}},
		&stub{name: "b", deps: []string{"a"}, calls: &calls, ops: []Op{{Kind: "create", Object: "b1"}, {Kind: "delete", Object: "b2", Remove: true}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	p := g.MakePlan(States{}, States{})
	if err := g.Apply(context.Background(), p, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"create a1", "create b1", "delete b2", "delete a2"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
	// The preview's order is the same as the real one.
	var preview []string
	for _, op := range p.Ops() {
		preview = append(preview, op.Kind+" "+op.Object)
	}
	if !slices.Equal(preview, want) {
		t.Fatalf("preview %v, want %v", preview, want)
	}
}

func TestApplyStopsAtTheFirstFailureAndNamesIt(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "a", calls: &calls, fail: "boom", ops: []Op{{Kind: "create", Object: "a1"}}},
		&stub{name: "b", deps: []string{"a"}, calls: &calls, ops: []Op{{Kind: "create", Object: "b1"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	err = g.Apply(context.Background(), g.MakePlan(States{}, States{}), nil)
	var se *StepError
	if !errors.As(err, &se) || se.Subsystem != "a" || se.Step != "apply" {
		t.Fatalf("%v", err)
	}
	if slices.Contains(calls, "create b1") {
		t.Fatal("b ran after its dependency failed")
	}
}

// A forward step that fails stops the forward pass and the removals that make way for what
// it would have made, but a removal that stands alone, such as a route a check has withdrawn,
// still runs: one object the kernel refuses mustn't keep a dead path in use. The control is the
// same removal without the mark, which doesn't run.
func TestIndependentRemovalsRunAfterAFailure(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "a", calls: &calls, ops: []Op{{Kind: "delete", Object: "a-old", Remove: true}}},
		&stub{name: "b", deps: []string{"a"}, calls: &calls, fail: "the kernel said no", ops: []Op{{Kind: "create", Object: "b1"}}},
		&stub{name: "c", deps: []string{"b"}, calls: &calls, ops: []Op{{Kind: "create", Object: "c1"},
			{Kind: "withdraw", Object: "c-checked", Remove: true, Independent: true}, {Kind: "remove", Object: "c-old", Remove: true}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	err = g.Apply(context.Background(), g.MakePlan(States{}, States{}), nil)
	var se *StepError
	if !errors.As(err, &se) || se.Subsystem != "b" || !strings.Contains(err.Error(), "the kernel said no") {
		t.Fatalf("the failure isn't named: %v", err)
	}
	if !slices.Contains(calls, "withdraw c-checked") {
		t.Errorf("the check's withdrawal didn't run after b failed: %v", calls)
	}
	for _, not := range []string{"create c1", "remove c-old", "delete a-old"} {
		if slices.Contains(calls, not) {
			t.Errorf("%s ran after b failed: %v", not, calls)
		}
	}
	// With nothing failing, it runs once, in its place in the reverse pass.
	calls = nil
	g, _ = NewGraph(&stub{name: "c", calls: &calls, ops: []Op{{Kind: "create", Object: "c1"}, {Kind: "withdraw", Object: "c-checked", Remove: true, Independent: true}}})
	if err := g.Apply(context.Background(), g.MakePlan(States{}, States{}), nil); err != nil || !slices.Equal(calls, []string{"create c1", "withdraw c-checked"}) {
		t.Errorf("no failure: %v, %v", calls, err)
	}
}

func TestProbeFiresAroundEachStep(t *testing.T) {
	var calls, points []string
	g, err := NewGraph(&stub{name: "a", calls: &calls, ops: []Op{{Kind: "create", Object: "a1"}, {Kind: "delete", Object: "a2", Remove: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(context.Background(), g.MakePlan(States{}, States{}), func(p string) { points = append(points, p) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"apply:forward:a:before", "apply:forward:a:after", "apply:reverse:a:before", "apply:reverse:a:after"}
	if !slices.Equal(points, want) {
		t.Fatalf("%v", points)
	}
}

type failsafeStub struct {
	stub
	err    error
	called *[]string
}

func (s *failsafeStub) Failsafe(context.Context) error {
	*s.called = append(*s.called, s.name)
	return s.err
}

// Every subsystem with a last-resort state gets to load it, even after one has failed,
// since each one loaded leaves the box safer. Those with none are skipped.
func TestFailsafeReachesEverySubsystemThatHasOne(t *testing.T) {
	var calls, called []string
	g, err := NewGraph(
		&failsafeStub{stub: stub{name: "a", calls: &calls}, err: errors.New("no firewall"), called: &called},
		&stub{name: "b", deps: []string{"a"}, calls: &calls},
		&failsafeStub{stub: stub{name: "c", deps: []string{"b"}, calls: &calls}, called: &called},
	)
	if err != nil {
		t.Fatal(err)
	}
	err = g.Failsafe(context.Background())
	if err == nil || !strings.Contains(err.Error(), "a: no firewall") {
		t.Errorf("a failure should be reported, naming the subsystem: %v", err)
	}
	if !slices.Equal(called, []string{"a", "c"}) {
		t.Errorf("called %v", called)
	}
}

type aloneStub struct {
	stub
	alone bool
}

func (s *aloneStub) FailsAlone() bool                 { return s.alone }
func (s *aloneStub) HoldClosed(context.Context) error { return nil }

// M13-8: at a restore, one that fails alone is set aside and the rest applies, its removals too; one
// that doesn't fail alone still ends the apply, which is the control, as does Apply outside a restore.
func TestApplyRestoreSetsAsideWhatFailsAlone(t *testing.T) {
	var calls []string
	mk := func(alone bool) *Graph {
		calls = nil
		g, err := NewGraph(
			&stub{name: "firewall", calls: &calls, ops: []Op{{Kind: "load", Object: "ruleset"}}},
			&aloneStub{stub: stub{name: "containers", deps: []string{"firewall"}, calls: &calls, fail: "busy", ops: []Op{{Kind: "start", Object: "manager"}}}, alone: alone},
			&stub{name: "routes", deps: []string{"firewall"}, calls: &calls, ops: []Op{{Kind: "add", Object: "default"}, {Kind: "del", Object: "old", Remove: true}}},
		)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := mk(true)
	alone, err := g.ApplyRestore(context.Background(), g.MakePlan(States{}, States{}), nil)
	if err != nil || alone["containers"] == nil || len(alone) != 1 {
		t.Fatalf("err %v, alone %v", err, alone)
	}
	if !slices.Contains(calls, "add default") || !slices.Contains(calls, "del old") {
		t.Errorf("the rest wasn't applied: %v", calls)
	}
	if !g.FailsAloneNamed("containers") || g.FailsAloneNamed("routes") {
		t.Error("FailsAloneNamed")
	}
	// Outside a restore, the same failure ends the apply.
	g = mk(true)
	if err := g.Apply(context.Background(), g.MakePlan(States{}, States{}), nil); err == nil {
		t.Error("Apply set aside a failure")
	}
	// The control: one that doesn't fail alone ends a restore's apply too.
	g = mk(false)
	if _, err := g.ApplyRestore(context.Background(), g.MakePlan(States{}, States{}), nil); err == nil {
		t.Error("a failure that isn't alone was set aside")
	}
	if g.HoldClosed(context.Background(), "containers") == nil {
		t.Error("held closed one that doesn't fail alone")
	}
}

// Nothing may depend on what fails alone, or the rest couldn't be restored without it.
func TestNothingDependsOnWhatFailsAlone(t *testing.T) {
	var calls []string
	_, err := NewGraph(&aloneStub{stub: stub{name: "containers", calls: &calls}, alone: true}, &stub{name: "after", deps: []string{"containers"}, calls: &calls})
	if err == nil || !strings.Contains(err.Error(), "fails alone") {
		t.Errorf("got %v", err)
	}
	if _, err := NewGraph(&aloneStub{stub: stub{name: "containers", calls: &calls}}, &stub{name: "after", deps: []string{"containers"}, calls: &calls}); err != nil {
		t.Errorf("the control, not alone: %v", err)
	}
}

type progressLog []string

func (p *progressLog) PassStart() { *p = append(*p, "start") }
func (p *progressLog) Passed(name string, alone error) {
	s := "passed " + name
	if alone != nil {
		s += " alone: " + alone.Error()
	}
	*p = append(*p, s)
}
func (p *progressLog) PassEnd() { *p = append(*p, "end") }

// An apply's forward pass tells its progress as it goes (A-845): each subsystem with a step, in order,
// with what was set aside, then the end; a pass that fails has no end, and a context with no
// Progress is told nothing.
func TestApplyTellsItsProgress(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "firewall", calls: &calls, ops: []Op{{Kind: "load", Object: "ruleset"}}},
		&aloneStub{stub: stub{name: "containers", deps: []string{"firewall"}, calls: &calls, fail: "busy", ops: []Op{{Kind: "start", Object: "manager"}}}, alone: true},
		&stub{name: "quiet", deps: []string{"firewall"}, calls: &calls},
		&stub{name: "routes", deps: []string{"firewall"}, calls: &calls, ops: []Op{{Kind: "add", Object: "default"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	var p progressLog
	if _, err := g.ApplyRestore(WithProgress(context.Background(), &p), g.MakePlan(States{}, States{}), nil); err != nil {
		t.Fatal(err)
	}
	want := "start|passed firewall|passed containers alone: apply containers: busy|passed routes|end"
	if got := strings.Join(p, "|"); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	// A pass that fails: the failure isn't Passed, and there's no end.
	p = nil
	if err := g.Apply(WithProgress(context.Background(), &p), g.MakePlan(States{}, States{}), nil); err == nil {
		t.Fatal("no failure")
	}
	if got := strings.Join(p, "|"); got != "start|passed firewall" {
		t.Errorf("failed pass: %s", got)
	}
}
