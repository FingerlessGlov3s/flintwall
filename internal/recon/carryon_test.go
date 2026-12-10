package recon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The graph the carry-on tests use, as the box's is in shape: a root (fw) that is Before what it
// guards, a chain (links, addrs, routes) and two independent branches (dns, mdns follows dns; ntp).
//
//	fw --Before--> links -> addrs -> routes
//	dns -> mdns
//	ntp
type precStub struct {
	stub
	before []string
}

func (s *precStub) Before() []string { return s.before }

func carryGraph(t *testing.T, calls *[]string, fail map[string]string) *Graph {
	t.Helper()
	mk := func(name string, deps ...string) stub {
		return stub{name: name, deps: deps, calls: calls, fail: fail[name], ops: []Op{
			{Kind: "create", Object: name + "1"},
			{Kind: "remove", Object: name + "-old", Remove: true},
		}}
	}
	g, err := NewGraph(
		&precStub{stub: mk("fw"), before: []string{"links"}},
		ptr(mk("links")),
		ptr(mk("addrs", "links")),
		ptr(mk("routes", "addrs")),
		ptr(mk("dns")),
		ptr(mk("mdns", "dns")),
		ptr(mk("ntp")),
	)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func ptr(s stub) *stub { return &s }

// A reconcile pass carries on past a failed subsystem: what follows it is skipped and said, and
// what doesn't is repaired. The control is a commit's Apply on the same plan and failure, which stops
// at the first failure and repairs nothing after it.
func TestReconcileCarriesOnPastAFailure(t *testing.T) {
	var calls []string
	g := carryGraph(t, &calls, map[string]string{"dns": "unbound refused the zone"})
	_, err := g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
	var pe *PassError
	if !errors.As(err, &pe) {
		t.Fatalf("no PassError: %v", err)
	}
	// The dependent is skipped, in both passes, and said.
	for _, not := range []string{"create mdns1", "remove mdns-old"} {
		if slices.Contains(calls, not) {
			t.Errorf("%s ran after dns failed: %v", not, calls)
		}
	}
	if len(pe.Failed) != 1 || pe.Failed[0].Subsystem != "dns" || !strings.Contains(pe.Failed[0].Error(), "unbound refused the zone") {
		t.Errorf("failed: %v", pe.Failed)
	}
	want := map[string]string{"mdns/forward": "dns", "mdns/reverse": "dns", "dns/reverse": "dns"}
	got := map[string]string{}
	for _, s := range pe.Skipped {
		got[s.Subsystem+"/"+s.Pass] = s.Because
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("skipped %v, want %v", got, want)
	}
	// The independent ones are repaired, removals too.
	for _, must := range []string{"create fw1", "create links1", "create addrs1", "create routes1", "create ntp1",
		"remove routes-old", "remove ntp-old", "remove fw-old"} {
		if !slices.Contains(calls, must) {
			t.Errorf("%s didn't run: %v", must, calls)
		}
	}
	// The control: a commit stops at the first failure.
	calls = nil
	g = carryGraph(t, &calls, map[string]string{"dns": "unbound refused the zone"})
	err = g.Apply(context.Background(), g.MakePlan(States{}, States{}), nil)
	var se *StepError
	if !errors.As(err, &se) || se.Subsystem != "dns" {
		t.Fatalf("commit: %v", err)
	}
	if errors.As(err, &pe) {
		t.Error("a commit's apply carried on")
	}
	order := g.Order()
	for _, c := range calls {
		name := strings.TrimSuffix(strings.TrimSuffix(strings.Fields(c)[1], "1"), "-old")
		if slices.Index(order, name) > slices.Index(order, "dns") {
			t.Errorf("a commit ran %s, after dns failed: %v", c, calls)
		}
	}
	if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "remove") }) {
		t.Errorf("a commit ran removals after a failure: %v", calls)
	}
	// And a restore's, which only sets aside what fails alone, stops too.
	calls = nil
	g = carryGraph(t, &calls, map[string]string{"dns": "unbound refused the zone"})
	if _, err := g.ApplyRestore(context.Background(), g.MakePlan(States{}, States{}), nil); err == nil || errors.As(err, &pe) {
		t.Errorf("restore: %v", err)
	}
	if slices.Contains(calls, "create ntp1") {
		t.Errorf("a restore carried on past a failure: %v", calls)
	}
}

// What a failed subsystem follows by Before is skipped as by DependsOn: a firewall that won't load
// leaves the ports down (fail closed). Its removals, and those of a failure's leaders, wait: they may
// still be in use. The control is ntp, unrelated, whose removal runs.
func TestReconcileSkipsAlongBeforeAndHoldsLeadersRemovals(t *testing.T) {
	var calls []string
	g := carryGraph(t, &calls, map[string]string{"fw": "the ruleset didn't load"})
	_, err := g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
	var pe *PassError
	if !errors.As(err, &pe) {
		t.Fatalf("%v", err)
	}
	for _, not := range []string{"create links1", "create addrs1", "create routes1", "remove routes-old", "remove fw-old"} {
		if slices.Contains(calls, not) {
			t.Errorf("%s ran after the firewall failed: %v", not, calls)
		}
	}
	for _, must := range []string{"create dns1", "create mdns1", "create ntp1", "remove ntp-old"} {
		if !slices.Contains(calls, must) {
			t.Errorf("%s didn't run: %v", must, calls)
		}
	}
	// A failure deep in the chain holds back its leaders' removals, but not its own forward leaders.
	calls = nil
	g = carryGraph(t, &calls, map[string]string{"routes": "no"})
	_, err = g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
	if !errors.As(err, &pe) {
		t.Fatalf("%v", err)
	}
	for _, not := range []string{"remove addrs-old", "remove links-old", "remove fw-old", "remove routes-old"} {
		if slices.Contains(calls, not) {
			t.Errorf("%s ran though routes, which follows it, failed: %v", not, calls)
		}
	}
	for _, must := range []string{"create fw1", "create links1", "create addrs1", "remove dns-old", "remove ntp-old"} {
		if !slices.Contains(calls, must) {
			t.Errorf("%s didn't run: %v", must, calls)
		}
	}
	held := 0
	for _, s := range pe.Skipped {
		if s.Pass == "reverse" && s.Because == "routes" {
			held++
		}
	}
	if held != 4 {
		t.Errorf("held removals said: %d, want 4 (routes, addrs, links, fw): %v", held, pe.Skipped)
	}
}

// An independent removal still runs in a skipped subsystem; the control is the same
// removal without the mark, which is skipped and said.
func TestReconcileRunsIndependentRemovalsInWhatItSkips(t *testing.T) {
	var calls []string
	g, err := NewGraph(
		&stub{name: "a", calls: &calls, fail: "no", ops: []Op{{Kind: "create", Object: "a1"}}},
		&stub{name: "b", deps: []string{"a"}, calls: &calls, ops: []Op{{Kind: "create", Object: "b1"},
			{Kind: "withdraw", Object: "b-checked", Remove: true, Independent: true}, {Kind: "remove", Object: "b-old", Remove: true}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
	if !slices.Contains(calls, "withdraw b-checked") {
		t.Errorf("the independent removal didn't run: %v", calls)
	}
	if slices.Contains(calls, "remove b-old") || slices.Contains(calls, "create b1") {
		t.Errorf("b's dependent ops ran: %v", calls)
	}
	if !strings.Contains(err.Error(), "b skipped 1 removal") || !strings.Contains(err.Error(), "b skipped 1 change") {
		t.Errorf("the skips aren't said: %v", err)
	}
}

// A failed op that makes or destroys something in a subsystem that doesn't follow it by name still
// skips that one: its plan assumed the op ran. The control is the same op without the ref.
func TestReconcileSkipsWhatAFailedOpMakesOrDestroys(t *testing.T) {
	for _, withRef := range []bool{true, false} {
		var calls []string
		op := Op{Kind: "recreate", Object: "tun0"}
		if withRef {
			op.Destroys = []Ref{{Subsystem: "z", Object: "route via tun0"}}
		}
		g, err := NewGraph(
			&stub{name: "a", calls: &calls, fail: "no", ops: []Op{op}},
			&stub{name: "z", calls: &calls, ops: []Op{{Kind: "add", Object: "route via tun0"}}},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, err = g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
		if ran := slices.Contains(calls, "add route via tun0"); ran == withRef {
			t.Errorf("with the ref %v: z ran %v: %v (%v)", withRef, ran, calls, err)
		}
	}
}

// Nothing silent: in every combination of failures, each part of the plan either ran, failed, or is
// in the skip list, exactly once. The positive control is that some combinations do skip, so an
// empty skip list can't pass.
func TestReconcileAccountsForEveryPart(t *testing.T) {
	names := []string{"fw", "links", "addrs", "routes", "dns", "mdns", "ntp"}
	sawSkip := false
	for mask := 1; mask < 1<<len(names); mask++ {
		fail := map[string]string{}
		for i, n := range names {
			if mask&(1<<i) != 0 {
				fail[n] = "no"
			}
		}
		var calls []string
		g := carryGraph(t, &calls, fail)
		_, err := g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil)
		var pe *PassError
		if !errors.As(err, &pe) {
			t.Fatalf("%v: %v", fail, err)
		}
		account := map[string]int{}
		for _, c := range calls {
			obj := strings.Fields(c)[1]
			pass := "forward"
			if strings.HasSuffix(obj, "-old") {
				pass = "reverse"
			}
			account[strings.TrimSuffix(strings.TrimSuffix(obj, "1"), "-old")+"/"+pass]++
		}
		for _, s := range pe.Skipped {
			account[s.Subsystem+"/"+s.Pass]++
			sawSkip = true
			if !strings.Contains(err.Error(), s.String()) {
				t.Errorf("%v: skip %s isn't in the error", fail, s)
			}
		}
		for _, f := range pe.Failed {
			if !strings.Contains(err.Error(), f.Error()) {
				t.Errorf("%v: failure %s isn't in the error", fail, f)
			}
		}
		for _, n := range names {
			for _, pass := range []string{"forward", "reverse"} {
				if account[n+"/"+pass] != 1 {
					t.Errorf("%v: %s/%s accounted for %d times; calls %v, skipped %v", fail, n, pass, account[n+"/"+pass], calls, pe.Skipped)
				}
			}
		}
	}
	if !sawSkip {
		t.Error("no combination skipped anything")
	}
}

// A pass out of time stops, and says what it didn't reach.
func TestReconcileOutOfTimeSaysWhatItDidntReach(t *testing.T) {
	var calls []string
	g := carryGraph(t, &calls, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := g.ApplyReconcile(ctx, g.MakePlan(States{}, States{}), nil)
	var pe *PassError
	if !errors.As(err, &pe) || len(calls) != 0 {
		t.Fatalf("%v, %v", err, calls)
	}
	if len(pe.Skipped) != 14 || !strings.Contains(err.Error(), "ran out of time") {
		t.Errorf("skipped %d: %v", len(pe.Skipped), err)
	}
	// The control: with time, all of it runs and nothing is said.
	calls = nil
	g = carryGraph(t, &calls, nil)
	if _, err := g.ApplyReconcile(context.Background(), g.MakePlan(States{}, States{}), nil); err != nil || len(calls) != 14 {
		t.Errorf("%v, %v", err, calls)
	}
}
