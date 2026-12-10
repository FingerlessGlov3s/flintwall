package supervisor

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func kinds(a []Action) []ActionKind {
	var out []ActionKind
	for _, x := range a {
		out = append(out, x.Kind)
	}
	return out
}

func has(a []Action, k ActionKind) bool {
	for _, x := range a {
		if x.Kind == k {
			return true
		}
	}
	return false
}

func TestHealthyStart(t *testing.T) {
	m := New(DefaultSettings())
	if a := m.Enable(t0); !has(a, Start) || m.State() != Starting {
		t.Fatalf("enable: %v %s", kinds(a), m.State())
	}
	m.Ready(t0.Add(2 * time.Second))
	if m.State() != Running || m.Healthy() || m.UpgradeVerdict() != Undecided {
		t.Fatal("healthy before settle-time")
	}
	m.Tick(t0.Add(61 * time.Second))
	if m.Healthy() {
		t.Fatal("healthy 59 s after ready, before settle-time")
	}
	m.Tick(t0.Add(62 * time.Second))
	if !m.Healthy() || m.UpgradeVerdict() != Pass {
		t.Fatal("not healthy after settle-time")
	}
}

func TestStartTimeout(t *testing.T) {
	m := New(DefaultSettings())
	m.Enable(t0)
	if a := m.Tick(t0.Add(29 * time.Second)); len(a) != 0 {
		t.Fatalf("stopped before start-timeout: %v", kinds(a))
	}
	a := m.Tick(t0.Add(30 * time.Second))
	if !has(a, Term) || m.UpgradeVerdict() != Fail {
		t.Fatalf("no ready in 30 s: %v %s", kinds(a), m.UpgradeVerdict())
	}
	// SIGTERM ignored: cgroup.kill after stop-timeout, and not before.
	if a := m.Tick(t0.Add(39 * time.Second)); has(a, Kill) {
		t.Fatal("killed before stop-timeout")
	}
	if a := m.Tick(t0.Add(40 * time.Second)); !has(a, Kill) {
		t.Fatal("not killed after stop-timeout")
	}
	m.Exited(t0.Add(40*time.Second), "killed by signal 9")
	if m.State() != Degraded || !strings.Contains(m.LastExit(), "start-timeout") {
		t.Fatalf("after a start timeout: %s, %q", m.State(), m.LastExit())
	}
}

func TestBackoffAndCrashLoop(t *testing.T) {
	m := New(DefaultSettings())
	now := t0
	m.Enable(now)
	var waits []time.Duration
	for i := 0; i < 6; i++ {
		m.Ready(now)
		now = now.Add(time.Second)
		a := m.Exited(now, "exited with status 1")
		if i < 4 && (m.State() != Degraded || has(a, Alarm)) {
			t.Fatalf("exit %d: %s %v", i+1, m.State(), kinds(a))
		}
		if i == 4 && (m.State() != CrashLooping || !has(a, Alarm)) {
			t.Fatalf("the fifth exit in 10 min isn't a crash loop: %s %v", m.State(), kinds(a))
		}
		if i == 5 && has(a, Alarm) {
			t.Fatal("the alarm was raised twice")
		}
		// Find when it starts again.
		start := now
		for !has(m.Tick(now), Start) {
			now = now.Add(100 * time.Millisecond)
		}
		waits = append(waits, now.Sub(start).Round(time.Second))
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 5 * time.Minute, 5 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("backoff %v, want %v", waits, want)
		}
	}
	if m.Restarts() != 6 {
		t.Errorf("restarts %d", m.Restarts())
	}
	// Up for 10 min: the backoff starts again from 1 s, and the alarm clears once settled.
	m.Ready(now)
	if a := m.Tick(now.Add(time.Minute)); !has(a, ClearAlarm) {
		t.Errorf("a crash loop's alarm didn't clear once it settled: %v", kinds(a))
	}
	now = now.Add(11 * time.Minute)
	m.Exited(now, "exited with status 1")
	if m.State() != Degraded {
		t.Fatalf("one exit after 11 min up: %s", m.State())
	}
	if a := m.Tick(now.Add(time.Second)); !has(a, Start) {
		t.Fatal("the backoff didn't reset after 10 minutes up")
	}
}

func TestDisableAndRestart(t *testing.T) {
	m := New(DefaultSettings())
	m.Enable(t0)
	m.Ready(t0)
	if a := m.Disable(t0); !has(a, Term) || m.State() != Stopping {
		t.Fatalf("disable: %v", kinds(a))
	}
	m.Exited(t0.Add(time.Second), "exited")
	if m.State() != Stopped {
		t.Fatalf("after disable: %s", m.State())
	}
	if a := m.Tick(t0.Add(time.Hour)); len(a) != 0 {
		t.Fatal("a disabled addon was started")
	}
	m.Enable(t0.Add(time.Hour))
	m.Ready(t0.Add(time.Hour))
	if a := m.Restart(t0.Add(time.Hour)); !has(a, Term) {
		t.Fatal("restart didn't stop it")
	}
	if a := m.Exited(t0.Add(time.Hour+time.Second), "exited"); !has(a, Start) {
		t.Fatalf("restart didn't start it again at once: %v", kinds(a))
	}
}

func TestRefusedStartIsNotRetried(t *testing.T) {
	m := New(DefaultSettings())
	m.Enable(t0)
	a := m.StartRefused(t0, "bin/x86_64/demo doesn't match the signed index")
	if m.State() != Failed || !has(a, Alarm) || m.UpgradeVerdict() != Fail {
		t.Fatalf("%s %v", m.State(), kinds(a))
	}
	if a := m.Tick(t0.Add(time.Hour)); has(a, Start) {
		t.Fatal("a package that changed on disk was started again")
	}
	if a := m.Enable(t0.Add(time.Hour)); !has(a, Start) {
		t.Fatal("the operator can't try again")
	}
}

func TestReportedFailure(t *testing.T) {
	m := New(DefaultSettings())
	m.Enable(t0)
	m.Ready(t0)
	if a := m.ReportedFailed(t0.Add(time.Second), "provider refused the login"); !has(a, Term) {
		t.Fatal("a failed addon wasn't stopped")
	}
	if m.UpgradeVerdict() != Fail {
		t.Fatal("an upgrade that reported failure passed")
	}
	m.Exited(t0.Add(2*time.Second), "exited")
	if m.State() != Degraded || !strings.Contains(m.LastExit(), "provider refused") {
		t.Fatalf("%s %q", m.State(), m.LastExit())
	}
}

// A start that failed for a cause that passes is tried again with the backoff, and past the loop
// count is a crash loop with its alarm. Control: a refused start stays failed.
func TestStartFailedIsRetried(t *testing.T) {
	m := New(DefaultSettings())
	m.Enable(t0)
	m.StartFailed(t0, "the cgroup still has processes")
	if m.State() != Degraded {
		t.Fatalf("state %s, want degraded", m.State())
	}
	if a := m.Tick(t0.Add(500 * time.Millisecond)); has(a, Start) {
		t.Fatal("started before the backoff")
	}
	if a := m.Tick(t0.Add(1100 * time.Millisecond)); !has(a, Start) {
		t.Fatalf("not tried again: %v", kinds(a))
	}
	if !strings.Contains(m.LastExit(), "not started: the cgroup") {
		t.Fatalf("last exit %q", m.LastExit())
	}
	alarmed := has(m.StartFailed(t0.Add(2*time.Second), "x"), Alarm)
	for i := 0; i < 6; i++ {
		m.Tick(t0.Add(time.Hour)) // the backoff is over: a start
		alarmed = alarmed || has(m.StartFailed(t0.Add(time.Duration(3+i)*time.Second), "x"), Alarm)
	}
	m.StartFailed(t0.Add(10*time.Second), "x")
	if !alarmed || m.State() != CrashLooping {
		t.Fatalf("no crash loop after repeated failures: %s alarmed=%v", m.State(), alarmed)
	}
	// a refusal is final
	r := New(DefaultSettings())
	r.Enable(t0)
	r.StartRefused(t0, "changed")
	if r.State() != Failed || has(r.Tick(t0.Add(time.Hour)), Start) {
		t.Fatal("a refusal was retried")
	}
}
