// Package trigger works out whether each trigger is active, from readings of the box's status and
// a clock, and what follows: objects held enabled or disabled while active, and one-shot actions
// on each change. It holds no process and touches nothing, so every rule in 15-triggers.md is a
// unit test here; the core feeds it status and carries out what it says through the managed
// layer (stage 11 of the M9 plan).
package trigger

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// State is a trigger's state, as /system/trigger print status shows it.
type State string

const (
	Unknown         State = "unknown" // within boot-grace
	Clear           State = "clear"
	Active          State = "active"
	PendingActivate State = "pending-activate"
	PendingClear    State = "pending-clear"
	HeldByLimit     State = "held-by-limit"
)

// Condition watches one status value of one object.
type Condition struct {
	ID     string
	Object string // path and name, such as /interface/pppoe-client/wan0
	Field  string // state by default
	// State is the value to match, with a leading ! to negate. Not case sensitive. Empty when a
	// numeric test is used.
	State string
	// Above and Below activate the condition; ClearAbove and ClearBelow, when set, are where it
	// lets go, so a value near the line doesn't flap it (audit: "Separate thresholds").
	Above, Below           *float64
	ClearAbove, ClearBelow *float64
}

// Trigger is one trigger's settings.
type Trigger struct {
	Name              string
	Disabled          bool
	MatchAll          bool
	ActivateAfter     time.Duration
	ClearAfter        time.Duration
	BootGrace         time.Duration
	FireAtBoot        bool
	MaxChangesPerHour int
	Conditions        []Condition
}

// Reading is a status value as the core read it. Absent is an object that isn't there now, such
// as a PPP interface between sessions (audit: "A watched object that disappears").
type Reading struct {
	// Unread is why the watched value could not be read, or did not fit its declared type, or is not known:
	// the condition then keeps the answer it had, and the trigger's status says why (A-4033). It is not
	// Absent, which is a row that is not there.
	Unread string
	Absent bool
	Value  string
	// Set, when not nil, is every value the reading holds at once, such as the interface of each next
	// hop of a route. A state condition then names one of them: true when it is in the set, and
	// the negated form true when it is in none. Value is the set written out, for display.
	Set []string
}

// Read gives the reading for a condition.
type Read func(c Condition) Reading

// match is a condition against a reading, with its last result for hysteresis.
func match(c Condition, r Reading, was bool) bool {
	if c.Above != nil || c.Below != nil {
		if r.Absent {
			return false
		}
		v, ok := number(r.Value)
		if !ok {
			return false
		}
		if c.Above != nil {
			line := *c.Above
			if was && c.ClearAbove != nil {
				line = *c.ClearAbove
			}
			if v > line {
				return true
			}
		}
		if c.Below != nil {
			line := *c.Below
			if was && c.ClearBelow != nil {
				line = *c.ClearBelow
			}
			if v < line {
				return true
			}
		}
		return false
	}
	want, neg := strings.CutPrefix(c.State, "!")
	got := r.Value
	if r.Absent {
		got = "absent"
	}
	eq := strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(want))
	if r.Set != nil && !r.Absent {
		eq = false
		for _, v := range r.Set {
			if strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(want)) {
				eq = true
			}
		}
	}
	return eq != neg
}

// number reads a number or a duration, as a handshake's age is.
func number(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, true
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d.Seconds(), true
	}
	return 0, false
}

// Change is something that happened to a trigger.
type Change struct {
	Trigger string
	From    State
	To      State
	// Fire is "on-activate" or "on-clear" when one-shot actions run; empty when they don't, as
	// for a state already true at boot without fire-at-boot.
	Fire string
	// Reason names the conditions that are true, or why it was held.
	Reason string
	Time   time.Time
}

// tstate is what the evaluator keeps for one trigger.
type tstate struct {
	state   State
	since   time.Time
	pending time.Time // when the conditions first said the other way
	changes []time.Time
	cond    map[string]bool
	unread  map[string]string // conditions that could not be read now, with why
	booted  bool              // boot-grace has passed and it has been evaluated once
	alarmed bool
	lastOn  time.Time
	lastOff time.Time
}

// Evaluator keeps every trigger's state.
type Evaluator struct {
	start time.Time
	ts    map[string]*tstate
}

// New makes an evaluator. start is when the box booted, for boot-grace.
func New(start time.Time) *Evaluator { return &Evaluator{start: start, ts: map[string]*tstate{}} }

// Status is one trigger's status.
type Status struct {
	State   State
	Since   time.Time
	Matched []string
	// Unread are the conditions held at their last answer because their value could not be read, as "id: why".
	Unread  []string
	Changes int
	LastOn  time.Time
	LastOff time.Time
}

// Status reads a trigger's status.
func (ev *Evaluator) Status(name string, now time.Time) Status {
	t := ev.ts[name]
	if t == nil {
		return Status{State: Unknown}
	}
	var m []string
	for id, on := range t.cond {
		if on {
			m = append(m, id)
		}
	}
	slices.Sort(m)
	var un []string
	for id, why := range t.unread {
		un = append(un, id+": "+why)
	}
	slices.Sort(un)
	return Status{State: t.state, Since: t.since, Matched: m, Unread: un, Changes: len(recent(t.changes, now)), LastOn: t.lastOn, LastOff: t.lastOff}
}

// Restore puts back what was kept across a reboot: when it last activated and cleared.
func (ev *Evaluator) Restore(name string, lastOn, lastOff time.Time) {
	t := ev.get(name)
	t.lastOn, t.lastOff = lastOn, lastOff
}

func (ev *Evaluator) get(name string) *tstate {
	t := ev.ts[name]
	if t == nil {
		t = &tstate{state: Unknown, cond: map[string]bool{}}
		ev.ts[name] = t
	}
	return t
}

func recent(ts []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= time.Hour {
		i++
	}
	return ts[i:]
}

// Forget drops a trigger that was removed.
func (ev *Evaluator) Forget(name string) { delete(ev.ts, name) }

// Step evaluates one trigger now. It's called on every status change and on a timer, and returns
// the changes, at most one.
func (ev *Evaluator) Step(tr Trigger, read Read, now time.Time) []Change {
	t := ev.get(tr.Name)
	if tr.Disabled {
		if t.state != Clear {
			from := t.state
			t.state, t.since, t.pending = Clear, now, time.Time{}
			// A disabled trigger holds nothing; its one-shot actions don't fire for being disabled.
			return []Change{{Trigger: tr.Name, From: from, To: Clear, Reason: "disabled", Time: now}}
		}
		return nil
	}
	if now.Sub(ev.start) < tr.BootGrace {
		t.state = Unknown
		return nil
	}
	var matched []string
	t.unread = nil
	for _, c := range tr.Conditions {
		r := read(c)
		if r.Unread != "" {
			// A value that could not be read is no evidence that it changed: the condition keeps the answer it had.
			if t.unread == nil {
				t.unread = map[string]string{}
			}
			t.unread[c.ID] = r.Unread
			if t.cond[c.ID] {
				matched = append(matched, c.ID)
			}
			continue
		}
		on := match(c, r, t.cond[c.ID])
		t.cond[c.ID] = on
		if on {
			matched = append(matched, c.ID)
		}
	}
	want := len(matched) > 0
	if tr.MatchAll {
		want = len(matched) == len(tr.Conditions) && len(tr.Conditions) > 0
	}
	reason := "conditions true: " + strings.Join(matched, ", ")
	if len(matched) == 0 {
		reason = "no condition true"
	}

	if !t.booted {
		// The first evaluation after boot-grace: the state is what's true, and nothing fires for
		// it unless fire-at-boot asks (15-triggers.md, "After a reboot?").
		t.booted = true
		from := t.state
		t.since, t.pending = now, time.Time{}
		ch := Change{Trigger: tr.Name, From: from, Reason: reason, Time: now}
		if want {
			t.state, ch.To = Active, Active
			t.lastOn = now
			if tr.FireAtBoot {
				ch.Fire = "on-activate"
			}
		} else {
			t.state, ch.To = Clear, Clear
		}
		return []Change{ch}
	}

	on := t.state == Active || t.state == PendingClear || (t.state == HeldByLimit && t.heldOn())
	if want == on {
		// Back to where it was before a pending change: nothing happened.
		switch t.state {
		case PendingActivate:
			t.state = Clear
		case PendingClear:
			t.state = Active
		}
		t.pending = time.Time{}
		if t.state == HeldByLimit && len(recent(t.changes, now)) < tr.MaxChangesPerHour {
			t.state = map[bool]State{true: Active, false: Clear}[on]
		}
		return nil
	}
	hold := tr.ActivateAfter
	pendingState := PendingActivate
	if on {
		hold, pendingState = tr.ClearAfter, PendingClear
	}
	if t.pending.IsZero() {
		t.pending = now
	}
	if now.Sub(t.pending) < hold {
		if t.state != HeldByLimit {
			t.state = pendingState
		}
		return nil
	}
	t.changes = recent(t.changes, now)
	if tr.MaxChangesPerHour > 0 && len(t.changes) >= tr.MaxChangesPerHour {
		if t.state != HeldByLimit {
			from := t.state
			t.held(on)
			return []Change{{Trigger: tr.Name, From: from, To: HeldByLimit, Time: now,
				Reason: fmt.Sprintf("%d changes in the last hour, its max-changes-per-hour: held %s", len(t.changes), map[bool]string{true: "active", false: "clear"}[on])}}
		}
		return nil
	}
	from := t.state
	t.changes = append(t.changes, now)
	t.pending, t.since = time.Time{}, now
	if want {
		t.state, t.lastOn = Active, now
		return []Change{{Trigger: tr.Name, From: from, To: Active, Fire: "on-activate", Reason: reason, Time: now}}
	}
	t.state, t.lastOff = Clear, now
	return []Change{{Trigger: tr.Name, From: from, To: Clear, Fire: "on-clear", Reason: reason, Time: now}}
}

// heldOn says whether a held trigger is held active. It's kept in the cond map under a key no
// condition id can have.
func (t *tstate) heldOn() bool { return t.cond["\x00held-on"] }

func (t *tstate) held(on bool) {
	t.state = HeldByLimit
	t.cond["\x00held-on"] = on
}

// IsActive reports whether the trigger's while-active actions apply: active, pending clear, or held
// active.
func (ev *Evaluator) IsActive(name string) bool {
	t := ev.ts[name]
	if t == nil {
		return false
	}
	return t.state == Active || t.state == PendingClear || (t.state == HeldByLimit && t.heldOn())
}

// Matches is one condition against a reading, for test: was is whether it was true before, for
// clear-above and clear-below.
func Matches(c Condition, r Reading, was bool) bool { return match(c, r, was) }
