// Package supervisor decides when an addon starts, stops and restarts, and whether it's healthy.
// It's a state machine driven by events and a clock, with no processes of its own, so every
// decision is tested on a fake clock. The core runs it with a real launcher (stage 6 of the M9
// plan; audit: "Health", "Restart and crash loop", "Stopping").
package supervisor

import (
	"fmt"
	"time"
)

// State is an addon's state as /system/addon shows it.
type State string

const (
	Stopped      State = "stopped"
	Starting     State = "starting"
	Running      State = "running"
	Degraded     State = "degraded"      // exited, and waiting to start again
	CrashLooping State = "crash-looping" // too many exits; still retrying at the longest interval
	Stopping     State = "stopping"
	Failed       State = "failed" // refused to start, such as a package changed on disk; needs the operator
)

// Settings are /system/addon's timers, with the audit's defaults.
type Settings struct {
	StartTimeout time.Duration // ready within this, 30 s
	SettleTime   time.Duration // and no exit or failure for this after, 60 s
	StopTimeout  time.Duration // SIGTERM, then this, then cgroup.kill, 10 s
	BackoffMin   time.Duration // 1 s
	BackoffMax   time.Duration // 5 min
	BackoffReset time.Duration // up this long resets the backoff, 10 min
	LoopExits    int           // this many exits
	LoopWindow   time.Duration // in this long is a crash loop: 5 in 10 min
}

// DefaultSettings are the audit's numbers.
func DefaultSettings() Settings {
	return Settings{StartTimeout: 30 * time.Second, SettleTime: 60 * time.Second, StopTimeout: 10 * time.Second,
		BackoffMin: time.Second, BackoffMax: 5 * time.Minute, BackoffReset: 10 * time.Minute, LoopExits: 5, LoopWindow: 10 * time.Minute}
}

// Action is what the machine asks its driver to do.
type Action struct {
	Kind   ActionKind
	Reason string
}

// ActionKind names an action.
type ActionKind string

const (
	Start      ActionKind = "start"       // check the package, then start the process
	Term       ActionKind = "term"        // SIGTERM to its init
	Kill       ActionKind = "kill"        // write 1 to cgroup.kill
	Alarm      ActionKind = "alarm"       // raise the addon's alarm with Reason
	ClearAlarm ActionKind = "clear-alarm" // it's healthy again
)

// Machine is one addon's supervisor.
type Machine struct {
	s        Settings
	state    State
	enabled  bool
	started  time.Time // when the current process started
	ready    time.Time // when it called ready, zero if it hasn't
	stopAt   time.Time // when a stop's timeout ends
	killed   bool
	next     time.Time // when to start again
	backoff  time.Duration
	exits    []time.Time
	restarts int
	last     string // last exit's reason
	why      string // why the machine itself stopped it, which the exit then reports
	alarmed  bool
	settled  bool
}

// New makes a stopped machine.
func New(s Settings) *Machine { return &Machine{s: s, state: Stopped} }

// State is the current state.
func (m *Machine) State() State { return m.state }

// Restarts counts starts after an exit, for status.
func (m *Machine) Restarts() int { return m.restarts }

// LastExit is the last exit's reason.
func (m *Machine) LastExit() string { return m.last }

// Uptime is how long the current process has run.
func (m *Machine) Uptime(now time.Time) time.Duration {
	if m.state != Running && m.state != Starting {
		return 0
	}
	return now.Sub(m.started)
}

// Enable starts it.
func (m *Machine) Enable(now time.Time) []Action {
	m.enabled = true
	if m.state == Stopped || m.state == Failed {
		m.exits, m.backoff, m.alarmed = nil, 0, false
		return m.start(now)
	}
	return nil
}

// Disable stops it.
func (m *Machine) Disable(now time.Time) []Action {
	m.enabled = false
	switch m.state {
	case Starting, Running:
		return m.stop(now)
	case Degraded, CrashLooping, Failed:
		m.state = Stopped
	}
	return nil
}

// Restart is the operator's restart action: stop, then start at once with no backoff.
func (m *Machine) Restart(now time.Time) []Action {
	if !m.enabled {
		return nil
	}
	switch m.state {
	case Starting, Running:
		acts := m.stop(now)
		m.next = now // start as soon as it has exited
		return acts
	case Degraded, CrashLooping, Failed:
		m.backoff = 0
		return m.start(now)
	}
	return nil
}

func (m *Machine) start(now time.Time) []Action {
	m.state, m.started, m.ready, m.killed, m.settled = Starting, now, time.Time{}, false, false
	return []Action{{Kind: Start}}
}

func (m *Machine) stop(now time.Time) []Action {
	m.state, m.stopAt = Stopping, now.Add(m.s.StopTimeout)
	return []Action{{Kind: Term, Reason: "stopping"}}
}

// StartFailed says the start didn't happen for a cause that can pass: a ZFS command, a cgroup file,
// a fork under memory pressure, processes of the last run still exiting. It counts as an exit, so
// the crash backoff and the crash-loop alarm apply and the start is tried again.
func (m *Machine) StartFailed(now time.Time, reason string) []Action {
	if m.state != Starting {
		return nil
	}
	m.why = ""
	return m.Exited(now, "not started: "+reason)
}

// StartRefused says the start didn't happen: the package changed on disk, Landlock is missing,
// or the sandbox couldn't be built. It isn't retried: these don't mend themselves.
func (m *Machine) StartRefused(now time.Time, reason string) []Action {
	m.state, m.last, m.alarmed = Failed, reason, true
	return []Action{{Kind: Alarm, Reason: "not started: " + reason}}
}

// Ready is the addon calling ready.
func (m *Machine) Ready(now time.Time) []Action {
	if m.state != Starting {
		return nil
	}
	m.state, m.ready = Running, now
	return nil
}

// ReportedFailed is the addon saying it has failed. It's stopped and treated as an exit.
func (m *Machine) ReportedFailed(now time.Time, reason string) []Action {
	if m.state != Starting && m.state != Running {
		return nil
	}
	m.why = "reported failed: " + reason
	m.next = time.Time{}
	return m.stop(now)
}

// Exited is the process ending, for whatever reason.
func (m *Machine) Exited(now time.Time, reason string) []Action {
	wasStopping := m.state == Stopping
	if m.why != "" {
		reason, m.why = m.why, ""
	}
	m.last = reason
	if !m.enabled {
		m.state = Stopped
		return nil
	}
	if wasStopping && !m.next.IsZero() && m.next.Before(now.Add(time.Nanosecond)) {
		// The operator's restart.
		m.next = time.Time{}
		m.restarts++
		return m.start(now)
	}
	if !m.ready.IsZero() && now.Sub(m.ready) >= m.s.BackoffReset {
		m.backoff, m.exits = 0, nil
	}
	m.exits = append(m.exits, now)
	for len(m.exits) > 0 && now.Sub(m.exits[0]) > m.s.LoopWindow {
		m.exits = m.exits[1:]
	}
	if m.backoff == 0 {
		m.backoff = m.s.BackoffMin
	} else {
		m.backoff = min(m.backoff*2, m.s.BackoffMax)
	}
	var acts []Action
	if len(m.exits) >= m.s.LoopExits {
		m.state, m.backoff = CrashLooping, m.s.BackoffMax
		if !m.alarmed {
			m.alarmed = true
			acts = append(acts, Action{Kind: Alarm, Reason: fmt.Sprintf("crash-looping: %d exits in %s, the last: %s", len(m.exits), m.s.LoopWindow, m.last)})
		}
	} else {
		m.state = Degraded
	}
	m.next = now.Add(m.backoff)
	return acts
}

// Tick is the clock: starts that are due, a start that's taking too long, a stop that's taking
// too long, and a start that has settled.
func (m *Machine) Tick(now time.Time) []Action {
	switch m.state {
	case Degraded, CrashLooping:
		if m.enabled && !now.Before(m.next) {
			m.restarts++
			return m.start(now)
		}
	case Starting:
		if now.Sub(m.started) >= m.s.StartTimeout {
			m.why = fmt.Sprintf("didn't call ready within start-timeout (%s)", m.s.StartTimeout)
			return m.stop(now)
		}
	case Stopping:
		if !m.killed && !now.Before(m.stopAt) {
			m.killed = true
			return []Action{{Kind: Kill, Reason: fmt.Sprintf("still running %s after SIGTERM", m.s.StopTimeout)}}
		}
	case Running:
		if !m.settled && now.Sub(m.ready) >= m.s.SettleTime {
			m.settled = true
			if m.alarmed && m.state == Running {
				m.alarmed = false
				return []Action{{Kind: ClearAlarm}}
			}
		}
	}
	return nil
}

// Healthy is the audit's health check: it called ready within start-timeout, and has run
// settle-time since without exiting or reporting failure. An upgrade that isn't healthy reverts.
func (m *Machine) Healthy() bool { return m.state == Running && m.settled }

// Verdict says, for an upgrade's start, whether it's decided yet and which way.
type Verdict string

const (
	Undecided Verdict = "undecided"
	Pass      Verdict = "pass"
	Fail      Verdict = "fail"
)

// UpgradeVerdict judges the first start of a new version: any exit, refusal, failure or missed
// ready before it has settled fails it, so the host reverts to the previous version.
func (m *Machine) UpgradeVerdict() Verdict {
	switch {
	case m.Healthy():
		return Pass
	case m.state == Starting || m.state == Running:
		return Undecided
	}
	return Fail
}
