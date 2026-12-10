package netdev

import (
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// What a check knows survives a restart of the core, for as long as the check couldn't have
// changed it and about what it still proves; anything else starts at initial-state, as a reboot
// does. Each case beside a control that differs only in what's tested.
func TestCheckStateSurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "checks.json")
	t0 := time.Unix(1_800_000_000, 0)
	spec := CheckSpec{ID: "c1", Name: "wan1", Type: "icmp", Target: "198.51.100.1", Interval: 10 * time.Second, Timeout: time.Second,
		Fail: 3, Recover: 2, Window: 10, Initial: "down"}
	// run makes a manager at a time, as a core starting then, has it learn from results, and saves.
	run := func(at time.Time, s CheckSpec, results ...bool) *checkManager {
		m := newCheckManager(func() time.Time { return at })
		m.load(file)
		m.configure(map[string]CheckSpec{s.ID: s})
		for i, ok := range results {
			m.runs[s.ID].observe(ProbeResult{OK: ok, At: at.Add(time.Duration(i) * time.Second)})
		}
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	restart := func(at time.Time) *checkManager {
		m := newCheckManager(func() time.Time { return at })
		m.load(file)
		return m
	}
	want := map[string]CheckSpec{"c1": spec}

	// Up, then a restart 5 s later: routes and peers see it up before anything is configured, and
	// after. The control is the same restart with no file, which starts down: the bug.
	run(t0, spec, true, true)
	m := restart(t0.Add(5 * time.Second))
	if st := m.states()["c1"]; st != "up" {
		t.Errorf("before configure, after a restart: %q, want up", st)
	}
	if v := m.verdicts(want)["c1"]; v != "up" {
		t.Errorf("the verdict after a restart: %q, want up", v)
	}
	m.configure(want)
	if st := m.states()["c1"]; st != "up" || m.specs()["c1"] != spec {
		t.Errorf("after configure: %q", st)
	}
	if v := newCheckManager(func() time.Time { return t0 }).verdicts(want)["c1"]; v != "down" {
		t.Errorf("the control, no file: %q, want initial-state", v)
	}

	// Stale: the last probe at t0+1s, and three failures ten seconds apart would have taken it
	// down by t0+32s. After that it's initial-state; just before, it's still up.
	run(t0, spec, true, true)
	if v := restart(t0.Add(31 * time.Second)).verdicts(want)["c1"]; v != "up" {
		t.Errorf("31 s on, inside what three failures take: %q", v)
	}
	if v := restart(t0.Add(33 * time.Second)).verdicts(want)["c1"]; v != "down" {
		t.Errorf("33 s on, longer than three failures take: %q, want initial-state", v)
	}
	// Two failures already: one more would do it, so it's good for one interval.
	run(t0, spec, true, true, false, false)
	if v := restart(t0.Add(15 * time.Second)).verdicts(want)["c1"]; v != "down" {
		t.Errorf("with two of three failures in, 15 s on: %q, want initial-state", v)
	}
	m = restart(t0.Add(5 * time.Second))
	m.configure(want)
	if r := m.runs["c1"]; r.state != "up" || r.t(0).fails != 2 {
		t.Errorf("with two failures in, 5 s on: it carries on from them: %s, %d failures", r.state, r.t(0).fails)
	}

	// What it proves changed while the core was down: nothing carries over.
	run(t0, spec, true, true)
	other := spec
	other.Target = "198.51.100.2"
	m = restart(t0.Add(5 * time.Second))
	if v := m.verdicts(map[string]CheckSpec{"c1": other})["c1"]; v != "down" {
		t.Errorf("another target: %q, want initial-state", v)
	}
	m.configure(map[string]CheckSpec{"c1": other})
	if st := m.runs["c1"].state; st != "unknown" {
		t.Errorf("another target, configured: %s", st)
	}

	// Down with initial-state=up stays down; the control with no file comes in as up.
	upFirst := spec
	upFirst.Initial = "up"
	run(t0, upFirst, false, false, false)
	if v := restart(t0.Add(5 * time.Second)).verdicts(map[string]CheckSpec{"c1": upFirst})["c1"]; v != "down" {
		t.Errorf("down before the restart: %q", v)
	}
	if v := newCheckManager(func() time.Time { return t0 }).verdicts(map[string]CheckSpec{"c1": upFirst})["c1"]; v != "up" {
		t.Errorf("the control, initial-state=up with no file: %q", v)
	}

	// A disabled check keeps its last state for as long as it's disabled, an hour or a day.
	run(t0, spec, true, true)
	stopped := spec
	stopped.Stopped = true
	run(t0, stopped)
	if v := restart(t0.Add(24 * time.Hour)).verdicts(map[string]CheckSpec{"c1": stopped})["c1"]; v != "up" {
		t.Errorf("disabled, a day on: %q, want its last state", v)
	}
	if v := restart(t0.Add(24 * time.Hour)).verdicts(want)["c1"]; v != "up" {
		t.Errorf("disabled then enabled across the restart: the state is the same check's: %q", v)
	}

	// No file at all, as after a reboot: initial-state.
	if v := newCheckManager(func() time.Time { return t0 }).verdicts(want)["c1"]; v != "down" {
		t.Errorf("no file: %q", v)
	}
}

// Through the plan: the review's case. An owned default in the kernel, its check
// up a moment ago, and the core restarted: nothing is withdrawn. The control is the same restart
// with nothing kept, which withdraws it, and a check whose target changed meanwhile, which too.
func TestARestartKeepsACheckedDefault(t *testing.T) {
	const chk, rt = "01J0000000000000000000000C", "01J0000000000000000000000R"
	build := func(target string) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/routing/check", row(t, o["/routing/check"], chk, map[string]any{"name": "wan1", "target": target, "gateway": "198.51.100.18", "source-interface": "wan1"}))
			b.Put("/ip/route", row(t, o["/ip/route"], rt, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.18"}, "check": chk}))
		})
	}
	e := build("198.51.100.250")
	cd, _ := (&Checks{}).Desired(e)
	spec := cd.(ChecksDesired)
	file := filepath.Join(t.TempDir(), "checks.json")
	t0 := time.Unix(1_800_000_000, 0)
	before := newCheckManager(func() time.Time { return t0 })
	before.load(file)
	before.configure(spec.Specs)
	for i := 0; i < 5; i++ {
		before.runs[chk].observe(ProbeResult{OK: true, At: t0})
	}
	if st := before.states()[chk]; st != "up" {
		t.Fatalf("the check before the restart: %s", st)
	}
	if err := before.save(); err != nil {
		t.Fatal(err)
	}
	plan := func(m *checkManager, e *schema.Effective) []string {
		k := &Kernel{checks: m}
		k.init()
		s := &Routes{k: k}
		rd, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		d := rd.(*RoutesDesired)
		act := actualWith(kernelOf("0.0.0.0/0", "198.51.100.18", "wan1"))
		act.World.Links["wan1"] = true
		act.World.Connected = append(act.World.Connected, Connected{Prefix: p("198.51.100.16/28"), Iface: "wan1"})
		act.World.Checks, act.World.CheckProves = m.states(), m.proving()
		var out []string
		for _, op := range s.Plan(d, act) {
			if op.Kind == "withdraw" {
				out = append(out, op.Object+" "+op.Detail)
			}
		}
		return out
	}
	restarted := newCheckManager(func() time.Time { return t0.Add(3 * time.Second) })
	restarted.load(file)
	if w := plan(restarted, e); len(w) != 0 {
		t.Errorf("after a restart, with the check up 3 s before: %v", w)
	}
	if w := plan(newCheckManager(func() time.Time { return t0 }), e); len(w) != 1 {
		t.Errorf("the control, a restart with nothing kept, withdraws it: %v", w)
	}
	moved := newCheckManager(func() time.Time { return t0.Add(3 * time.Second) })
	moved.load(file)
	if w := plan(moved, build("198.51.100.251")); len(w) != 1 {
		t.Errorf("the check's target changed while the core was down, so what it knew is of no use: %v", w)
	}
}

// What a BGP peer's check is taken as on the first pass after a restart, or in the commit
// that adds the check, when the manager doesn't run it yet: its initial-state, as routes take it,
// not up. The control is initial-state=up. Once the check knows, what it knows.
func TestCheckVerdictsBeforeTheCheckRuns(t *testing.T) {
	const chk = "01J0000000000000000000000C"
	build := func(initial string) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/routing/check", row(t, o["/routing/check"], chk, map[string]any{"name": "up1", "target": "198.51.100.250", "initial-state": initial}))
		})
	}
	k := &Kernel{checks: newCheckManager(time.Now)}
	if v := k.CheckVerdicts(build("down"))[chk]; v != "down" {
		t.Errorf("a check nothing runs yet, initial-state down: %q", v)
	}
	if v := k.CheckVerdicts(build("up"))[chk]; v != "up" {
		t.Errorf("the control, initial-state up: %q", v)
	}
	e := build("down")
	cd, _ := (&Checks{}).Desired(e)
	k.checks.configure(cd.(ChecksDesired).Specs)
	for i := 0; i < 5; i++ {
		k.checks.runs[chk].observe(ProbeResult{OK: true, At: time.Now()})
	}
	if v := k.CheckVerdicts(e)[chk]; v != "up" {
		t.Errorf("once it has answered: %q", v)
	}
}
