// Package lifecycle is one container's state machine: starting, stopping with its timeout, the
// restart policy with its backoff and its limit, the health check with its retries and start period,
// and the manual hold. It's pure, driven by events and a clock, and returns what to do, so every
// sequence is a unit test on a fake clock. The manager carries the actions out.
package lifecycle

import (
	"fmt"
	"time"
)

// States, as /container's state shows them.
const (
	Stopped   = "stopped"
	Starting  = "starting"
	Running   = "running"
	Unhealthy = "unhealthy"
	Stopping  = "stopping"
	Held      = "held"
	Failed    = "failed"
	Disabled  = "disabled"
	BackOff   = "backing-off" // shown as stopped with next-restart-at
)

// Health states.
const (
	HealthNone      = "none"
	HealthStarting  = "starting"
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
)

// Policy is what config says about a container's life.
type Policy struct {
	Restart     string // no, on-failure, always
	RestartMax  int    // 0 is unlimited
	Backoff     time.Duration
	BackoffMax  time.Duration
	StopSignal  string
	StopTimeout time.Duration

	HealthOn          bool
	HealthInterval    time.Duration
	HealthTimeout     time.Duration
	HealthRetries     int
	HealthStartPeriod time.Duration
	HealthAction      string // none, restart, stop
}

// Action is something for the manager to do.
type Action struct {
	Kind   string // start, signal, kill, health
	Signal string
	Why    string
}

func (a Action) String() string {
	if a.Signal != "" {
		return a.Kind + " " + a.Signal
	}
	return a.Kind
}

// Exit is how a container's process ended.
type Exit struct {
	Code   int
	Signal string
	OOM    bool
}

// Reason is last-exit-reason.
func (e Exit) Reason() string {
	switch {
	case e.OOM:
		return "oom-killed"
	case e.Signal != "":
		return "signal"
	}
	return "exit"
}

// Machine is one container.
type Machine struct {
	P Policy

	State       string
	Health      string
	HealthSince time.Time
	StartedAt   time.Time
	ExitedAt    time.Time
	NextStart   time.Time
	Restarts    int // since the last manual start
	LastExit    Exit
	LastReason  string // as last-exit-reason shows it, health included

	enabled  bool
	held     bool // a manual stop holds until a manual start
	failures int  // starts in a row that ended badly, for the backoff and restart-max
	stopBy   time.Time
	// killBy is when a stop whose kill was sent must have ended: past it the shim is taken as stuck.
	killBy time.Time
	// spawnBy is when a shim that was started and has not reported must have: past it the start failed.
	spawnBy   time.Time
	restartIt bool // a stop on the way to a restart
	ended     bool // it exited and the policy left it stopped: only a new attempt starts it
	healthDue time.Time
	healthBad int
	healthRun bool
	because   string // why the coming exit happens, when the manager caused it
}

// New is a container that hasn't started.
func New(p Policy) *Machine { return &Machine{P: p, State: Stopped, Health: HealthNone} }

// Enable says whether config wants the container running: enabled, its image present, the component
// compatible, and start-on-boot or a commit asking. A container held by a manual stop stays held.
func (m *Machine) Enable(on bool, now time.Time) []Action {
	was := m.enabled
	m.enabled = on
	if on && !was && m.State == Stopping && !m.held {
		// Enabled again while the disable's stop is still under way: it starts once it's down. Found
		// on the lab (T-CT-9): a pair's standby taking over within a stop's timeout left it stopped.
		m.restartIt = true
		return nil
	}
	if !on {
		m.ended = false
		if m.active() {
			return m.stop(now, false, "disabled")
		}
		m.State = Disabled
		return nil
	}
	if m.State == Disabled {
		m.State = Stopped
		m.ended = false
	}
	if m.ended && m.State == Stopped {
		// Config being sent again is no new attempt: a container that ended by itself, with a policy that
		// doesn't restart that, stays down until its config changes, an operator starts it or it is
		// disabled and enabled (CT-RESTART-1).
		return nil
	}
	if m.held || m.State == Failed || m.active() || m.State == BackOff {
		return nil
	}
	return m.start(now)
}

// Reconfigured is a changed config reaching a container that failed or is backing off: a new
// config is a new attempt, with its count of failures from nothing, so a fix (or update-policy's
// revert) brings it back. A manual stop still holds.
func (m *Machine) Reconfigured(now time.Time) []Action {
	if m.held || !m.enabled || (m.State != Failed && m.State != BackOff) {
		return nil
	}
	m.Restarts, m.failures = 0, 0
	return m.start(now)
}

// ReconfiguredEnded is a changed config reaching a container that ended with a policy that left it
// stopped: a new attempt too.
func (m *Machine) ReconfiguredEnded(now time.Time) []Action {
	if !m.ended || m.held || !m.enabled || m.State != Stopped {
		return nil
	}
	m.ended = false
	m.Restarts, m.failures = 0, 0
	return m.start(now)
}

// ManualStart clears a hold and a failure and starts.
func (m *Machine) ManualStart(now time.Time) []Action {
	m.held, m.ended, m.Restarts, m.failures = false, false, 0, 0
	if !m.enabled {
		return nil
	}
	if m.active() {
		return nil
	}
	return m.start(now)
}

// ManualStop stops it and holds it stopped until ManualStart.
func (m *Machine) ManualStop(now time.Time) []Action {
	m.held = true
	if m.active() {
		return m.stop(now, false, "manual stop")
	}
	m.State = Held
	return nil
}

// Restart stops it and starts it again.
func (m *Machine) Restart(now time.Time) []Action {
	m.held = false
	if m.active() {
		return m.stop(now, true, "restart")
	}
	return m.start(now)
}

func (m *Machine) active() bool {
	return m.State == Starting || m.State == Running || m.State == Unhealthy || m.State == Stopping
}

func (m *Machine) start(now time.Time) []Action {
	m.State = Starting
	m.NextStart = time.Time{}
	return []Action{{Kind: "start"}}
}

func (m *Machine) stop(now time.Time, thenStart bool, why string) []Action {
	if m.State == Stopping {
		m.restartIt = m.restartIt || thenStart
		return nil
	}
	m.State = Stopping
	m.restartIt = thenStart
	m.stopBy = now.Add(m.P.StopTimeout)
	return []Action{{Kind: "signal", Signal: m.P.StopSignal, Why: why}}
}

// StartTimeout is how long a started shim has to report its container's start. Prepare and the
// network wait are not counted: the limit begins when the shim is spawned.
const StartTimeout = 2 * time.Minute

// KillTimeout is how long after the kill a stop may wait for the shim's end: past it the shim is stuck
// (stopped by a signal, or blocked), and the stop is ended as for a shim that is gone.
const KillTimeout = 30 * time.Second

// Spawned is the shim being started: it has StartTimeout to say the container is up, or exit.
func (m *Machine) Spawned(now time.Time) { m.spawnBy = now.Add(StartTimeout) }

// Started is crun having started its process.
func (m *Machine) Started(now time.Time) {
	m.spawnBy = time.Time{}
	if m.State == Stopping {
		// The shim's report of a start can come a tick after a stop began (a config change within a second
		// of the container coming up): the container is up, the stop is under way, and its kill at the
		// timeout still comes. Taking it as running again lost the restart, and the container kept its old
		// mounts and settings.
		m.StartedAt = now
		return
	}
	m.State = Running
	m.StartedAt = now
	m.healthBad, m.healthRun = 0, false
	if m.P.HealthOn {
		m.Health, m.HealthSince = HealthStarting, now
		m.healthDue = now.Add(m.P.HealthInterval)
	} else {
		m.Health = HealthNone
	}
}

// StartFailed is crun refusing or failing to start it, which counts as a bad exit.
func (m *Machine) StartFailed(now time.Time, why string) []Action {
	return m.Exited(now, Exit{Code: -1, Signal: ""}, why)
}

// Exited is its process ending, by itself or by a stop.
func (m *Machine) Exited(now time.Time, e Exit, why string) []Action {
	wasStopping := m.State == Stopping
	ranFor := now.Sub(m.StartedAt)
	m.LastExit, m.ExitedAt = e, now
	m.LastReason = e.Reason()
	switch {
	case m.because != "":
		m.LastReason = m.because
	case why != "" && m.LastReason == "exit":
		m.LastReason = why
	}
	m.because = ""
	m.Health = HealthNone
	m.stopBy, m.spawnBy, m.killBy = time.Time{}, time.Time{}, time.Time{}
	if wasStopping {
		if m.restartIt && m.enabled && !m.held {
			m.restartIt = false
			m.Restarts++
			return m.start(now)
		}
		m.restartIt = false
		switch {
		case m.held:
			m.State = Held
		case !m.enabled:
			m.State = Disabled
		default:
			m.State = Stopped
		}
		return nil
	}
	if !m.enabled {
		m.State = Disabled
		return nil
	}
	bad := e.Code != 0 || e.Signal != "" || e.OOM
	again := m.P.Restart == "always" || (m.P.Restart == "on-failure" && bad)
	if !again {
		m.State = Stopped
		m.ended = true
		return nil
	}
	// A container that stayed up longer than the longest backoff starts its count again, so a
	// crash once a day doesn't add up to failed.
	if !m.StartedAt.IsZero() && ranFor > m.P.BackoffMax && m.P.BackoffMax > 0 {
		m.failures = 0
	}
	m.failures++
	if m.P.RestartMax > 0 && m.failures > m.P.RestartMax {
		m.State = Failed
		m.NextStart = time.Time{}
		return nil
	}
	m.State = BackOff
	m.NextStart = now.Add(m.Delay())
	return nil
}

// Delay is the wait before the next restart: restart-backoff, doubling for each failure in a row,
// up to restart-backoff-max.
func (m *Machine) Delay() time.Duration {
	d := m.P.Backoff
	for i := 1; i < m.failures && d < m.P.BackoffMax; i++ {
		d *= 2
	}
	if d > m.P.BackoffMax {
		d = m.P.BackoffMax
	}
	return d
}

// Tick moves time on: a restart that's due, a stop that's overdue, a health check that's due.
func (m *Machine) Tick(now time.Time) []Action {
	switch {
	case m.State == Starting && !m.spawnBy.IsZero() && !now.Before(m.spawnBy):
		m.spawnBy = time.Time{}
		return []Action{{Kind: "startlate", Why: "the shim did not report the container's start in " + StartTimeout.String()}}
	case m.State == BackOff && !now.Before(m.NextStart):
		m.Restarts++
		return m.start(now)
	case m.State == Stopping && !m.stopBy.IsZero() && !now.Before(m.stopBy):
		m.stopBy, m.killBy = time.Time{}, now.Add(KillTimeout)
		return []Action{{Kind: "kill", Signal: "SIGKILL", Why: fmt.Sprintf("still running %s after %s", m.P.StopTimeout, m.P.StopSignal)}}
	case m.State == Stopping && !m.killBy.IsZero() && !now.Before(m.killBy):
		m.killBy = time.Time{}
		return []Action{{Kind: "stuck", Why: "the shim did not end " + KillTimeout.String() + " after the kill"}}
	case (m.State == Running || m.State == Unhealthy) && m.P.HealthOn && !m.healthRun && !now.Before(m.healthDue):
		m.healthRun = true
		return []Action{{Kind: "health"}}
	}
	return nil
}

// HealthResult is a check's outcome.
func (m *Machine) HealthResult(now time.Time, ok bool) []Action {
	m.healthRun = false
	m.healthDue = now.Add(m.P.HealthInterval)
	if m.State != Running && m.State != Unhealthy {
		return nil
	}
	if ok {
		m.healthBad = 0
		if m.Health != HealthHealthy {
			m.Health, m.HealthSince = HealthHealthy, now
		}
		m.State = Running
		return nil
	}
	if now.Sub(m.StartedAt) < m.P.HealthStartPeriod {
		return nil
	}
	m.healthBad++
	if m.healthBad < m.P.HealthRetries {
		return nil
	}
	if m.Health != HealthUnhealthy {
		m.Health, m.HealthSince = HealthUnhealthy, now
	}
	m.State = Unhealthy
	switch m.P.HealthAction {
	case "restart":
		m.because = "health"
		return m.stop(now, true, "unhealthy")
	case "stop":
		m.because = "health"
		m.held = true
		return m.stop(now, false, "unhealthy")
	}
	return nil
}
