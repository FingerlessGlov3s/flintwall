package netdev

import (
	"strings"
	"testing"
	"time"
)

// T-CHECK-QUORUM (A-5170). Three targets, each judged on its own by fail-threshold and
// recover-threshold, and the check by down-when and up-when. Every expected state is written here from
// the decision: down once down-when targets are failing, up once up-when are passing, else as it was.
// The controls: one failing target of three moves nothing at the default majority, and the same
// failures with down-when=1 do.
func TestCheckQuorum(t *testing.T) {
	at := time.Unix(1000, 0)
	n := 0
	type step struct {
		target int
		ok     bool
	}
	// run feeds the steps, each target's results in turn, and returns the run.
	run := func(spec CheckSpec, steps ...step) *checkRun {
		r := &checkRun{spec: spec, state: "unknown"}
		for _, s := range steps {
			n++
			res := ProbeResult{OK: s.ok, At: at.Add(time.Duration(n) * time.Second)}
			if !s.ok {
				res.Err = "timeout"
			}
			r.observeTarget(s.target, res)
		}
		return r
	}
	all := func(ok bool, targets ...int) []step {
		var out []step
		for _, i := range targets {
			out = append(out, step{i, ok}, step{i, ok})
		}
		return out
	}
	base := CheckSpec{Target: "198.51.100.1", Targets: "198.51.100.1,198.51.100.2,198.51.100.3", Fail: 2, Recover: 2, Window: 10, Initial: "down"}
	cat := func(parts ...[]step) []step {
		var out []step
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	up := all(true, 0, 1, 2)

	if r := run(base, up...); r.state != "up" || r.effective() != "up" {
		t.Fatalf("three targets answering: up, not %s", r.state)
	}
	// The control: one of three failing moves nothing under majority.
	r := run(base, cat(up, all(false, 0))...)
	if r.state != "up" {
		t.Errorf("the control: one of three failing keeps the check up at majority, not %s", r.state)
	}
	if r.t(0).state != "down" || r.t(1).state != "up" {
		t.Errorf("each target has its own state: %s, %s", r.t(0).state, r.t(1).state)
	}
	if q := r.quorumLine(); q != "1 of 3 targets failing (down at 2 failing, up at 2 passing)" {
		t.Errorf("the quorum line: %q", q)
	}
	// Two of three: down, and it says which.
	r = run(base, cat(up, all(false, 0, 1))...)
	if r.state != "down" {
		t.Errorf("two of three failing take it down at majority, not %s", r.state)
	}
	if w := r.why(); !strings.HasPrefix(w, "2 of 3 targets failing") || !strings.Contains(w, "198.51.100.1 timeout") || !strings.Contains(w, "198.51.100.2 timeout") || strings.Contains(w, "198.51.100.3") {
		t.Errorf("the reason names the two failing targets and not the third: %q", w)
	}
	// The same failures with down-when=1 (the control for the quorum): one is enough.
	one := base
	one.DownWhen = "1"
	if r := run(one, cat(up, all(false, 0))...); r.state != "down" {
		t.Errorf("down-when=1: one failing target takes it down, not %s", r.state)
	}
	// all: three of three.
	every := base
	every.DownWhen = "all"
	if r := run(every, cat(up, all(false, 0, 1))...); r.state != "up" {
		t.Errorf("down-when=all: two of three failing keep it up, not %s", r.state)
	}
	if r := run(every, cat(up, all(false, 0, 1, 2))...); r.state != "down" {
		t.Errorf("down-when=all: three of three take it down, not %s", r.state)
	}
	// Recovery at auto (2 passing for 3 targets and down-when 2): one target back keeps it down, two bring it up.
	r = run(base, cat(up, all(false, 0, 1, 2), all(true, 0))...)
	if r.state != "down" {
		t.Errorf("one of three back: still down (needs 2 passing), not %s", r.state)
	}
	r = run(base, cat(up, all(false, 0, 1, 2), all(true, 0, 1))...)
	if r.state != "up" {
		t.Errorf("two of three back: up, not %s", r.state)
	}
	// up-when=all: a set that flaps comes back only once every target answers.
	strict := base
	strict.UpWhen = "all"
	r = run(strict, cat(up, all(false, 0, 1, 2), all(true, 0, 1))...)
	if r.state != "down" {
		t.Errorf("up-when=all: two of three back keep it down, not %s", r.state)
	}
	r = run(strict, cat(up, all(false, 0, 1, 2), all(true, 0, 1, 2))...)
	if r.state != "up" {
		t.Errorf("up-when=all: all three back bring it up, not %s", r.state)
	}
	// Between the two (one failing, one passing, one not yet heard of): the check stays as it was,
	// which for a check nobody has proved is its initial state.
	r = run(base, all(false, 0)...)
	r.observeTarget(1, ProbeResult{OK: true, At: at})
	if r.state != "unknown" || r.effective() != "down" {
		t.Errorf("one failing, one heard once, one unknown: no verdict yet, initial-state down, not %s / %s", r.state, r.effective())
	}
	// hold-down applies to the check's verdict.
	hd := base
	hd.HoldDown = time.Hour
	if r := run(hd, cat(up, all(false, 0, 1), all(true, 0, 1))...); r.state != "down" {
		t.Errorf("hold-down keeps the check down though its targets came back, not %s", r.state)
	}
	// One target: every quorum is one, as before.
	single := CheckSpec{Target: "198.51.100.1", Fail: 2, Recover: 2, Window: 10, Initial: "down", DownWhen: "majority", UpWhen: "auto"}
	if d, u := single.quorum(); d != 1 || u != 1 {
		t.Errorf("one target: down at %d, up at %d, wanted 1 and 1", d, u)
	}
	if r := run(single, all(true, 0)...); r.state != "up" || r.quorumLine() != "" {
		t.Errorf("one target: up with no quorum line, not %s %q", r.state, r.quorumLine())
	}
}

// T-CHECK-QUORUM: the status has a row per target and the check's totals, and a route's detail says
// how the targets stand (A-5172).
func TestCheckStatusPerTarget(t *testing.T) {
	m := newCheckManager(time.Now)
	spec := CheckSpec{ID: "c1", Name: "wan1", Type: "icmp", Target: "198.51.100.1", Targets: "198.51.100.1,198.51.100.2,198.51.100.3", Fail: 1, Recover: 1, Window: 10, Initial: "down", Interval: time.Second, Timeout: time.Second}
	m.configure(map[string]CheckSpec{"c1": spec})
	r := m.runs["c1"]
	at := time.Unix(2000, 0)
	r.observeTarget(0, ProbeResult{OK: false, Err: "timeout", At: at})
	r.observeTarget(1, ProbeResult{OK: false, Err: "no-route", At: at})
	r.observeTarget(2, ProbeResult{OK: true, Latency: 3 * time.Millisecond, At: at})
	st := m.statusOf("c1")
	rows, _ := st["targets"].([]map[string]any)
	if len(rows) != 3 {
		t.Fatalf("a row per target: %v", st["targets"])
	}
	want := []struct{ target, state, err string }{{"198.51.100.1", "down", "timeout"}, {"198.51.100.2", "down", "no-route"}, {"198.51.100.3", "up", ""}}
	for i, w := range want {
		if rows[i]["target"] != w.target || rows[i]["state"] != w.state || (w.err != "" && rows[i]["last-error"] != w.err) {
			t.Errorf("row %d: %v, wanted %v", i, rows[i], w)
		}
	}
	if rows[2]["latency"] != "3ms" {
		t.Errorf("the answering target's latency: %v", rows[2]["latency"])
	}
	if st["state"] != "down" || st["quorum"] != "2 of 3 targets failing (down at 2 failing, up at 2 passing)" {
		t.Errorf("the check: %v, %q", st["state"], st["quorum"])
	}
	if st["sent"] != uint64(3) || st["received"] != uint64(1) {
		t.Errorf("the check's totals over its targets: sent %v, received %v", st["sent"], st["received"])
	}
	if d := m.detail("c1"); !strings.HasPrefix(d, "2 of 3 targets failing") || !strings.Contains(d, "198.51.100.2 no-route") {
		t.Errorf("a route's detail: %q", d)
	}
}
