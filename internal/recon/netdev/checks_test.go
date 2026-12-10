package netdev

import (
	"strings"
	"testing"
	"time"
)

// A change to what a check tests starts it again from initial-state, as what it knew was
// about something else: each field that decides what a probe proves, one at a time. The control: a
// change to its timing, thresholds or name keeps what it knows.
func TestChangingWhatACheckTestsForgetsItsState(t *testing.T) {
	base := CheckSpec{ID: "c1", Name: "web", Type: "http", Target: "192.0.2.80", Port: 80, HTTPPath: "/health", HTTPHost: "a.example", HTTPStatus: "200-299",
		Interval: 10 * time.Second, Timeout: time.Second, Fail: 3, Recover: 2, Window: 10, Initial: "down", TTL: 64, PacketSize: 56}
	upWith := func() *checkManager {
		m := newCheckManager(time.Now)
		m.configure(map[string]CheckSpec{"c1": base})
		m.runs["c1"].state = "up"
		return m
	}
	for _, c := range []struct {
		what string
		edit func(*CheckSpec)
	}{
		{"the URL's path", func(s *CheckSpec) { s.HTTPPath = "/ready" }},
		{"the Host", func(s *CheckSpec) { s.HTTPHost = "b.example" }},
		{"the scheme", func(s *CheckSpec) { s.HTTPTLS = true }},
		{"certificate checking", func(s *CheckSpec) { s.HTTPVerify = true }},
		{"the status wanted", func(s *CheckSpec) { s.HTTPStatus = "204" }},
		{"the name asked", func(s *CheckSpec) { s.DNSName = "example.org" }},
		{"the record type", func(s *CheckSpec) { s.DNSType = "AAAA" }},
		{"the answer wanted", func(s *CheckSpec) { s.DNSExpect = "192.0.2.1" }},
		{"what's sent", func(s *CheckSpec) { s.TCPSend = "PING" }},
		{"what's expected", func(s *CheckSpec) { s.TCPExpect = "PONG" }},
		{"the TTL", func(s *CheckSpec) { s.TTL = 2 }},
		{"the DSCP", func(s *CheckSpec) { s.DSCP = 46 }},
		{"the size", func(s *CheckSpec) { s.PacketSize = 1400 }},
		{"the target", func(s *CheckSpec) { s.Target = "192.0.2.81" }},
		{"every target replaced", func(s *CheckSpec) { s.Targets = "192.0.2.81,192.0.2.82" }},
	} {
		m := upWith()
		spec := base
		c.edit(&spec)
		m.configure(map[string]CheckSpec{"c1": spec})
		if got := m.states()["c1"]; got != "down" {
			t.Errorf("%s changed, and the check still says %s, what it knew of the old one", c.what, got)
		}
	}
	for _, c := range []struct {
		what string
		edit func(*CheckSpec)
	}{
		{"the interval", func(s *CheckSpec) { s.Interval = 5 * time.Second }},
		{"fail-threshold", func(s *CheckSpec) { s.Fail = 5 }},
		{"recover-threshold", func(s *CheckSpec) { s.Recover = 1 }},
		{"the latency threshold", func(s *CheckSpec) { s.LatencyThreshold = time.Second }},
		{"the name", func(s *CheckSpec) { s.Name = "web2"; s.TableName = "check-web2" }},
		{"events", func(s *CheckSpec) { s.Event = true }},
		// N1: a target added, or taken away, leaves the others' word standing.
		{"a target added", func(s *CheckSpec) { s.Targets = "192.0.2.80,192.0.2.81" }},
		// A-5173: the quorum is a threshold.
		{"down-when", func(s *CheckSpec) { s.DownWhen = "all" }},
		{"up-when", func(s *CheckSpec) { s.UpWhen = "1" }},
	} {
		m := upWith()
		spec := base
		c.edit(&spec)
		m.configure(map[string]CheckSpec{"c1": spec})
		if got := m.states()["c1"]; got != "up" {
			t.Errorf("the control: %s changed, which proves the same thing, and the state went to %s", c.what, got)
		}
	}
}

// The state machine with A-118's thresholds, one sample at a time, each beside a run that differs
// only in that setting, so each can be seen to be what moved the state.
func TestCheckThresholds(t *testing.T) {
	base := CheckSpec{Fail: 3, Recover: 2, Window: 10, Initial: "down"}
	at := time.Unix(1000, 0)
	feed := func(spec CheckSpec, samples ...ProbeResult) *checkRun {
		r := &checkRun{spec: spec, state: "unknown"}
		for i, s := range samples {
			s.At = at.Add(time.Duration(i) * time.Second)
			r.observe(s)
		}
		return r
	}
	ok := func(ms int) ProbeResult { return ProbeResult{OK: true, Latency: time.Duration(ms) * time.Millisecond} }
	lost := ProbeResult{Err: "timeout"}

	// latency-threshold: slow replies fail, where the control takes them.
	slow := []ProbeResult{ok(10), ok(10), ok(300), ok(300), ok(300)}
	if r := feed(base, slow...); r.state != "up" {
		t.Errorf("the control: replies of any speed keep it up, not %s", r.state)
	}
	lat := base
	lat.LatencyThreshold = 100 * time.Millisecond
	if r := feed(lat, slow...); r.state != "down" || !strings.Contains(r.last.Err, "slow") {
		t.Errorf("three replies over 100ms should take it down: %s, %q", r.state, r.last.Err)
	}

	// loss-threshold: two lost in ten is 20%, under fail-threshold's three in a row.
	lossy := []ProbeResult{ok(10), ok(10), lost, ok(10), lost, ok(10), ok(10)}
	if r := feed(base, lossy...); r.state != "up" {
		t.Errorf("the control: with no loss threshold, it's up, not %s", r.state)
	}
	// 2 lost in 7 is 28%: under a threshold of 30, and over one of 25.
	loss := base
	loss.LossThreshold, loss.HasLoss = 30, true
	if r := feed(loss, lossy...); r.state != "up" {
		t.Errorf("28%% is under 30%%, so it stays up: %s", r.state)
	}
	loss.LossThreshold = 25
	if r := feed(loss, lossy...); r.state != "down" || !strings.Contains(r.t(0).why, "loss") {
		t.Errorf("28%% is over 25%%, so it should be down: %s, %q", r.state, r.t(0).why)
	}

	// jitter-threshold: replies alternating 10 and 90ms have 80ms of jitter.
	jumpy := []ProbeResult{ok(10), ok(90), ok(10), ok(90), ok(10)}
	if r := feed(base, jumpy...); r.state != "up" {
		t.Errorf("the control: jitter alone keeps it up, not %s", r.state)
	}
	jit := base
	jit.JitterThreshold = 50 * time.Millisecond
	if r := feed(jit, jumpy...); r.state != "down" || !strings.Contains(r.t(0).why, "jitter") {
		t.Errorf("80ms of jitter is over 50ms: %s, %q", r.state, r.t(0).why)
	}

	// hold-down: down at the third failure, then two successes would bring it up at once.
	flap := []ProbeResult{ok(1), ok(1), lost, lost, lost, ok(1), ok(1)}
	if r := feed(base, flap...); r.state != "up" {
		t.Errorf("the control: two successes bring it back, not %s", r.state)
	}
	hd := base
	hd.HoldDown = 10 * time.Second
	if r := feed(hd, flap...); r.state != "down" {
		t.Errorf("held down for 10s, it can't be up 2s after going down: %s", r.state)
	}
	if r := feed(hd, append(flap, ok(1), ok(1), ok(1), ok(1), ok(1), ok(1), ok(1), ok(1))...); r.state != "up" {
		t.Errorf("once the hold-down's over, it comes up: %s", r.state)
	}

	// startup-delay: the state holds for the delay, and samples still count.
	early := []ProbeResult{ok(1), ok(1), ok(1)}
	if r := feed(base, early...); r.state != "up" {
		t.Errorf("the control: with no delay it's up, not %s", r.state)
	}
	sd := base
	sd.StartupDelay = 5 * time.Second
	if r := feed(sd, early...); r.state != "unknown" || r.t(0).received != 3 {
		t.Errorf("within the delay, the state stays where it started, with the samples counted: %s, %d", r.state, r.t(0).received)
	}
	if r := feed(sd, append(early, ok(1), ok(1), ok(1))...); r.state != "up" {
		t.Errorf("after the delay, it goes up: %s", r.state)
	}
}

// N9. A reply time is shown in milliseconds to a tenth, not as the nanoseconds of a time.Duration. The control is a
// reply of 100 ms or more, which has no use for a decimal, and one under a millisecond.
func TestLatencyIsShownInMilliseconds(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{8837788 * time.Nanosecond, "8.8ms"},
		{412 * time.Microsecond, "0.4ms"},
		{45123456 * time.Nanosecond, "45.1ms"},
		{250 * time.Millisecond, "250ms"},
		{0, "0ms"},
		{3 * time.Millisecond, "3ms"},
	} {
		if got := latencyText(c.d); got != c.want {
			t.Errorf("latencyText(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// N1. Editing the targets of a check that keeps one or more of them keeps its state, and each target
// kept its own run, so a route it drives is not withdrawn for the probes it takes to know again. The
// controls are a change with no target left in common, and a change of what a probe proves, which still
// start the check again. Both families, as the targets are addresses.
func TestEditingTargetsKeepsWhatTheRestShowed(t *testing.T) {
	for _, fam := range []struct{ a, b, c, d string }{
		{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"},
		{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"},
	} {
		base := CheckSpec{ID: "c1", Name: "wan", Type: "icmp", Targets: fam.a + "," + fam.b + "," + fam.c,
			Interval: 10 * time.Second, Timeout: time.Second, Fail: 3, Recover: 2, Window: 10, Initial: "down"}
		m := newCheckManager(time.Now)
		m.configure(map[string]CheckSpec{"c1": base})
		r := m.runs["c1"]
		r.state = "up"
		r.ensureTargets()
		for _, tr := range r.targets[:2] {
			tr.state = "up"
		}
		kept := r.targets[0]

		// One of three replaced: two still answer.
		edit := base
		edit.Targets = fam.a + "," + fam.b + "," + fam.d
		if got := m.verdicts(map[string]CheckSpec{"c1": edit})["c1"]; got != "up" {
			t.Errorf("%s: a route's verdict for the edited check is %s, want up", fam.a, got)
		}
		m.configure(map[string]CheckSpec{"c1": edit})
		if got := m.states()["c1"]; got != "up" {
			t.Errorf("%s: one target of three replaced, and the check says %s", fam.a, got)
		}
		r = m.runs["c1"]
		if len(r.targets) != 3 || r.targets[0] != kept || r.targets[2].addr != fam.d || r.targets[2].state != "unknown" {
			t.Errorf("%s: the targets after the edit: %+v", fam.a, r.targets)
		}

		// Control: every target replaced is another thing proved.
		all := base
		all.Targets = "198.51.100.9,2001:db8::9"
		if got := m.verdicts(map[string]CheckSpec{"c1": all})["c1"]; got != "down" {
			t.Errorf("%s: control: no target in common, verdict %s, want down", fam.a, got)
		}
		m.configure(map[string]CheckSpec{"c1": all})
		if got := m.states()["c1"]; got != "down" {
			t.Errorf("%s: control: no target in common, and the check says %s", fam.a, got)
		}
	}
}

// hold-down is measured from the moment the check went down, not from its last failure: a long outage
// ends the hold with it, and a flap inside the hold neither restarts it nor shortens it. Each case has
// a run with a longer hold-down as the control that the hold is what keeps the state down.
func TestHoldDownRunsFromGoingDown(t *testing.T) {
	base := CheckSpec{Fail: 3, Recover: 2, Window: 10, Initial: "down", HoldDown: 10 * time.Second}
	t0 := time.Unix(1000, 0)
	type s struct {
		at int // seconds after t0
		ok bool
	}
	feed := func(spec CheckSpec, samples ...s) *checkRun {
		r := &checkRun{spec: spec, state: "unknown"}
		for _, x := range samples {
			res := ProbeResult{At: t0.Add(time.Duration(x.at) * time.Second), OK: x.ok}
			if !x.ok {
				res.Err = "timeout"
			}
			r.observe(res)
		}
		return r
	}
	up := []s{{0, true}, {1, true}}
	down := []s{{2, false}, {3, false}, {4, false}} // goes down at 4
	// A long outage: failures to 30, then two replies at 31 and 32.
	var long []s
	long = append(long, up...)
	long = append(long, down...)
	for i := 5; i <= 30; i++ {
		long = append(long, s{i, false})
	}
	long = append(long, s{31, true}, s{32, true})
	if r := feed(base, long...); r.state != "up" {
		t.Errorf("down since 4, replies at 31 and 32 with a 10s hold: the hold ran from the last failure, not from going down: %s", r.state)
	}
	longHold := base
	longHold.HoldDown = 60 * time.Second
	if r := feed(longHold, long...); r.state != "down" {
		t.Errorf("the control: a 60s hold from 4 still holds at 32: %s", r.state)
	}
	// A flap inside the hold: replies at 5 and 6 are held, it fails again at 7 to 9, replies at 15 and 16.
	flap := append(append(append([]s{}, up...), down...), s{5, true}, s{6, true}, s{7, false}, s{8, false}, s{9, false}, s{15, true}, s{16, true})
	if r := feed(base, flap...); r.state != "up" {
		t.Errorf("a second fall inside the hold restarted it: down since 4, replies at 15 and 16, 10s hold: %s", r.state)
	}
	if r := feed(base, flap[:len(flap)-2]...); r.state != "down" {
		t.Errorf("the control: still down at 9: %s", r.state)
	}
	shortReplies := append(append([]s{}, flap[:len(flap)-2]...), s{12, true}, s{13, true})
	if r := feed(base, shortReplies...); r.state != "down" {
		t.Errorf("replies at 12 and 13 are 9s after going down, under the 10s hold: %s", r.state)
	}
	if r := feed(longHold, flap...); r.state != "down" {
		t.Errorf("the control: a 60s hold still holds at 16: %s", r.state)
	}
}
