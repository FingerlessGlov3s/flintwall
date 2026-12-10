package lifecycle

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func pol() Policy {
	return Policy{Restart: "on-failure", RestartMax: 5, Backoff: time.Second, BackoffMax: time.Minute,
		StopSignal: "SIGTERM", StopTimeout: 10 * time.Second}
}

func acts(a []Action) string {
	var s []string
	for _, x := range a {
		s = append(s, x.String())
	}
	return strings.Join(s, ",")
}

func at(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

func TestStartAndCleanExit(t *testing.T) {
	m := New(pol())
	if a := acts(m.Enable(true, t0)); a != "start" {
		t.Fatalf("enable: %s", a)
	}
	m.Started(at(1))
	if m.State != Running {
		t.Fatal(m.State)
	}
	// on-failure: a clean exit stays stopped. The control for the restart below.
	m.Exited(at(5), Exit{Code: 0}, "")
	if m.State != Stopped || m.NextStart != (time.Time{}) {
		t.Errorf("clean exit: %s", m.State)
	}
}

func TestBackoffDoublesToItsCapThenFails(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	now := t0
	var waits []string
	for i := 0; i < 7; i++ {
		m.Started(now)
		m.Exited(now.Add(100*time.Millisecond), Exit{Code: 1}, "")
		if m.State == Failed {
			break
		}
		if m.State != BackOff {
			t.Fatalf("round %d: %s", i, m.State)
		}
		w := m.NextStart.Sub(now.Add(100 * time.Millisecond))
		waits = append(waits, w.String())
		// Nothing happens before it's due.
		if a := m.Tick(m.NextStart.Add(-time.Millisecond)); len(a) != 0 {
			t.Fatalf("restarted early: %s", acts(a))
		}
		now = m.NextStart
		if a := acts(m.Tick(now)); a != "start" {
			t.Fatalf("not restarted when due: %q", a)
		}
	}
	if got := strings.Join(waits, " "); got != "1s 2s 4s 8s 16s" {
		t.Errorf("waits %s", got)
	}
	if m.State != Failed || m.Restarts != 5 {
		t.Errorf("after restart-max: %s, %d restarts", m.State, m.Restarts)
	}
	// A failed container stays down until a manual start, which clears the count.
	if a := m.Tick(now.Add(time.Hour)); len(a) != 0 {
		t.Error("a failed container restarted")
	}
	if a := acts(m.ManualStart(now.Add(time.Hour))); a != "start" || m.Restarts != 0 {
		t.Errorf("manual start: %s %d", a, m.Restarts)
	}
}

func TestBackoffCapsAtMax(t *testing.T) {
	p := pol()
	p.RestartMax = 0
	m := New(p)
	m.Enable(true, t0)
	now := t0
	for i := 0; i < 12; i++ {
		m.Started(now)
		m.Exited(now, Exit{Signal: "SIGSEGV"}, "")
		now = m.NextStart
		m.Tick(now)
	}
	if m.Delay() != time.Minute || m.State == Failed {
		t.Errorf("delay %s, %s", m.Delay(), m.State)
	}
}

func TestStableRunResetsTheCount(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.Exited(at(1), Exit{Code: 1}, "")
	m.Tick(m.NextStart)
	m.Started(m.NextStart)
	m.Exited(at(3), Exit{Code: 1}, "")
	if m.Delay() != 2*time.Second {
		t.Fatalf("second failure %s", m.Delay())
	}
	m.Tick(m.NextStart)
	m.Started(at(10))
	m.Exited(at(10+3600), Exit{Code: 1}, "")
	if m.Delay() != time.Second {
		t.Errorf("after an hour up: %s", m.Delay())
	}
}

func TestPolicies(t *testing.T) {
	for _, c := range []struct {
		policy string
		exit   Exit
		want   string
	}{
		{"no", Exit{Code: 1}, Stopped},
		{"on-failure", Exit{Code: 1}, BackOff},
		{"on-failure", Exit{OOM: true, Signal: "SIGKILL"}, BackOff},
		{"on-failure", Exit{Code: 0}, Stopped},
		{"always", Exit{Code: 0}, BackOff},
	} {
		p := pol()
		p.Restart = c.policy
		m := New(p)
		m.Enable(true, t0)
		m.Started(t0)
		m.Exited(at(1), c.exit, "")
		if m.State != c.want {
			t.Errorf("%s with %+v: %s", c.policy, c.exit, m.State)
		}
	}
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.Exited(at(1), Exit{OOM: true, Signal: "SIGKILL"}, "")
	if m.LastReason != "oom-killed" {
		t.Errorf("reason %s", m.LastReason)
	}
}

// A manual stop holds, through an exit and a re-enable, until a manual start.
func TestManualStopHolds(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	if a := acts(m.ManualStop(at(1))); a != "signal SIGTERM" {
		t.Fatalf("stop: %s", a)
	}
	if a := acts(m.Tick(at(11))); a != "kill SIGKILL" {
		t.Fatalf("after stop-timeout: %q", a)
	}
	m.Exited(at(12), Exit{Signal: "SIGKILL"}, "")
	if m.State != Held {
		t.Fatalf("after stop: %s", m.State)
	}
	if a := m.Enable(true, at(13)); len(a) != 0 || m.State != Held {
		t.Errorf("a commit started a held container: %s %s", acts(a), m.State)
	}
	if a := m.Tick(at(100)); len(a) != 0 {
		t.Error("a held container restarted")
	}
	if a := acts(m.ManualStart(at(101))); a != "start" {
		t.Errorf("manual start: %q", a)
	}
}

func TestStopBeforeTimeoutDoesntKill(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.ManualStop(at(1))
	m.Exited(at(3), Exit{Code: 0}, "")
	if a := m.Tick(at(20)); len(a) != 0 {
		t.Errorf("killed after it exited: %s", acts(a))
	}
}

func TestDisableStops(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	if a := acts(m.Enable(false, at(1))); a != "signal SIGTERM" {
		t.Fatal(a)
	}
	m.Exited(at(2), Exit{Signal: "SIGTERM"}, "")
	if m.State != Disabled {
		t.Errorf("%s", m.State)
	}
	if a := acts(m.Enable(true, at(3))); a != "start" {
		t.Errorf("re-enabled: %s", a)
	}
}

func TestRestart(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.Restart(at(1))
	if a := acts(m.Exited(at(2), Exit{Signal: "SIGTERM"}, "")); a != "start" || m.Restarts != 1 {
		t.Errorf("restart: %q %d", a, m.Restarts)
	}
}

func healthPol(action string) Policy {
	p := pol()
	p.HealthOn, p.HealthInterval, p.HealthTimeout, p.HealthRetries, p.HealthStartPeriod, p.HealthAction = true, 10*time.Second, 5*time.Second, 3, 30*time.Second, action
	return p
}

func checks(m *Machine, from, n int, ok bool) (last []Action) {
	for i := 0; i < n; i++ {
		now := at(from + 10*i)
		if a := m.Tick(now); acts(a) != "health" {
			panic(fmt.Sprintf("no check due at %d: %q in %s", from+10*i, acts(a), m.State))
		}
		last = m.HealthResult(now, ok)
	}
	return last
}

func TestHealth(t *testing.T) {
	p := healthPol("none")
	p.HealthRetries = 2
	m := New(p)
	m.Enable(true, t0)
	m.Started(t0)
	if m.Health != HealthStarting {
		t.Fatal(m.Health)
	}
	// In the start period failures don't count, however many there are.
	checks(m, 10, 2, false)
	if m.Health != HealthStarting {
		t.Fatalf("start period: %s", m.Health)
	}
	checks(m, 30, 1, true)
	if m.Health != HealthHealthy || m.State != Running {
		t.Fatalf("healthy: %s %s", m.Health, m.State)
	}
	checks(m, 40, 1, false)
	if m.Health != HealthHealthy {
		t.Fatalf("one failure of two: %s", m.Health)
	}
	checks(m, 50, 1, false)
	if m.Health != HealthUnhealthy || m.State != Unhealthy {
		t.Fatalf("two failures: %s %s", m.Health, m.State)
	}
	checks(m, 60, 1, true)
	if m.State != Running || m.Health != HealthHealthy {
		t.Errorf("recovered: %s %s", m.State, m.Health)
	}
}

func TestHealthActions(t *testing.T) {
	m := New(healthPol("restart"))
	m.Enable(true, t0)
	m.Started(t0)
	if a := acts(checks(m, 30, 3, false)); a != "signal SIGTERM" {
		t.Fatalf("restart action: %q", a)
	}
	if a := acts(m.Exited(at(55), Exit{Signal: "SIGTERM"}, "")); a != "start" || m.LastReason != "health" {
		t.Errorf("after the stop: %q, reason %s", a, m.LastReason)
	}
	m = New(healthPol("stop"))
	m.Enable(true, t0)
	m.Started(t0)
	checks(m, 30, 3, false)
	m.Exited(at(55), Exit{Signal: "SIGTERM"}, "")
	if m.State != Held || m.LastReason != "health" {
		t.Errorf("stop action: %s %s", m.State, m.LastReason)
	}
}

// Found on the lab (T-CT-9): enabled again while the disable's stop is under way, it starts once
// it's down; left disabled, it stays down, which is the control (TestDisableStops).
func TestReenabledWhileStoppingStartsOnceDown(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.Enable(false, at(1))
	if a := m.Enable(true, at(2)); len(a) != 0 {
		t.Fatalf("acted before it was down: %s", acts(a))
	}
	if a := acts(m.Exited(at(3), Exit{Signal: "SIGTERM"}, "")); a != "start" {
		t.Errorf("once down: %q, state %s", a, m.State)
	}
	// A manual stop still holds, whatever config says.
	h := New(pol())
	h.Enable(true, t0)
	h.Started(t0)
	h.ManualStop(at(1))
	h.Enable(true, at(2))
	if a := h.Exited(at(3), Exit{Signal: "SIGTERM"}, ""); len(a) != 0 || h.State != Held {
		t.Errorf("a held container started: %s %s", acts(a), h.State)
	}
}

// A shim that is alive and stuck reports nothing after the kill. A second limit ends the stop, as
// for a shim that is gone. The controls: before the limit nothing more is done, and an exit ends it.
func TestAStuckShimEndsTheStopAfterTheKill(t *testing.T) {
	m := New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.ManualStop(at(1))
	if a := acts(m.Tick(at(12))); a != "kill SIGKILL" {
		t.Fatalf("at the stop timeout: %s", a)
	}
	if a := m.Tick(at(12).Add(KillTimeout - time.Second)); len(a) != 0 {
		t.Errorf("before the second limit: %s", acts(a))
	}
	if a := acts(m.Tick(at(12).Add(KillTimeout))); a != "stuck" {
		t.Fatalf("at the second limit: %q", a)
	}
	if a := m.Tick(at(12).Add(2 * KillTimeout)); len(a) != 0 {
		t.Errorf("asked twice: %s", acts(a))
	}
	// Control: an exit after the kill ends the stop and the limit goes with it.
	m = New(pol())
	m.Enable(true, t0)
	m.Started(t0)
	m.ManualStop(at(1))
	m.Tick(at(12))
	m.Exited(at(13), Exit{Signal: "SIGKILL"}, "")
	if a := m.Tick(at(12).Add(KillTimeout)); len(a) != 0 {
		t.Errorf("after it exited: %s", acts(a))
	}
}
