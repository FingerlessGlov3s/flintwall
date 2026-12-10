package bootsteps

import (
	"errors"
	"os"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Tracker turns the boot's apply, as the engine tells it (commit.BootReporter), into the steps on
// the consoles. A step is shown once every subsystem in it is past in the apply's forward pass, and
// every step before it has been shown, so they always come in the same order: ok if each of its
// subsystems applied, failed if one was set aside (it fails alone, and the rest of the box goes on
// without it) or ended the attempt. A restore that fails tries once more, applying everything, and
// the steps start again under a note saying so. When the boot's apply ends in the failsafe state,
// each step not shown is failed, as none of it is in force, with a note saying what is.
type Tracker struct {
	P *Printer
	// Forwarding reads the kernel's forwarding switches, for the forwarding step's label: the step
	// says what the kernel has, which is off when the config has it off.
	Forwarding func() (v4, v6 bool, err error)

	order    []string
	pos      map[string]int
	members  map[Step][]int
	next     int
	failures map[Step]error
	shown    map[Step]bool
	fatal    bool
	attempts int
	// failsafe is whether loading the failsafe state was tried, and failsafeErr how it went.
	failsafe    bool
	failsafeErr error
}

// Failsafe is told how loading the failsafe state went, after the restore failed.
func (t *Tracker) Failsafe(err error) { t.failsafe, t.failsafeErr = true, err }

// Attempt starts an attempt of the restore.
func (t *Tracker) Attempt(order []string, cfg *schema.Config) {
	t.attempts++
	if t.attempts > 1 {
		t.P.Note("That failed, so the core tries again, applying everything.")
	}
	colour := false
	if cfg != nil {
		if rows := cfg.Rows(system.ConsolePath); len(rows) > 0 {
			colour = rows[0].Get("serial-color").Bool()
		}
	}
	t.P.SerialColor = func() bool { return colour }
	t.order = order
	t.pos = map[string]int{}
	t.members = map[Step][]int{}
	for i, name := range order {
		t.pos[name] = i
		s := StepOf(name)
		t.members[s] = append(t.members[s], i)
	}
	t.next, t.fatal = 0, false
	t.failures = map[Step]error{}
	t.shown = map[Step]bool{}
}

// PassStart implements recon.Progress.
func (t *Tracker) PassStart() { t.next = 0 }

// Passed implements recon.Progress.
func (t *Tracker) Passed(subsystem string, alone error) {
	i, ok := t.pos[subsystem]
	if !ok {
		return
	}
	if alone != nil {
		t.fail(StepOf(subsystem), alone)
	}
	t.next = max(t.next, i+1)
	t.flush()
}

// PassEnd implements recon.Progress.
func (t *Tracker) PassEnd() {
	t.next = len(t.order)
	t.flush()
}

// Failed is told a failure: one that ends the attempt, or a subsystem set aside after its apply,
// when what it applied didn't hold. A step already shown as ok is shown again, failed.
func (t *Tracker) Failed(subsystem string, err error, fatal bool) {
	if fatal {
		if t.fatal {
			return
		}
		t.fatal = true
	}
	var s Step
	if subsystem == "" {
		// No one subsystem's: the first step not shown is where it stopped.
		for _, st := range Steps {
			if !t.shown[st] {
				s = st
				break
			}
		}
		if s == "" {
			return
		}
	} else {
		s = StepOf(subsystem)
	}
	t.fail(s, err)
	if t.shown[s] {
		t.P.Step(s, s.Label(), Failed, t.failures[s].Error())
		return
	}
	if !fatal {
		return
	}
	// The steps before it that are past are shown as they are, then this one, failed.
	for _, st := range Steps {
		if st == s {
			break
		}
		if !t.shown[st] && t.past(st) {
			t.show(st)
		}
	}
	t.show(s)
}

func (t *Tracker) fail(s Step, err error) {
	// The step names the subsystem's part already, so the error is the subsystem's own words.
	var se *recon.StepError
	if errors.As(err, &se) {
		err = se.Err
	}
	if t.failures[s] == nil {
		t.failures[s] = err
	}
}

// End is told the boot's apply is over: nil when the revision is applied, the error that put the box
// in its failsafe state, or why nothing was applied.
func (t *Tracker) End(err error) {
	defer t.P.End()
	if t.shown == nil {
		t.shown = map[Step]bool{}
	}
	if err == nil {
		t.next = len(t.order)
		t.flush()
		return
	}
	first := true
	for _, s := range Steps {
		if t.shown[s] {
			continue
		}
		detail := ""
		if first && t.attempts == 0 {
			detail = err.Error()
		}
		first = false
		t.shown[s] = true
		t.P.Step(s, s.Label(), Failed, detail)
	}
	switch {
	case t.failsafe && t.failsafeErr == nil:
		t.P.Note("The box is in its failsafe state: everything is denied but SSH on management interfaces.")
	case t.failsafe:
		// The error says which part didn't load; what is in force then is for core-state and the CLI to read.
		t.P.Note("The failsafe state didn't load either: " + OneLine(t.failsafeErr.Error(), 200))
	}
	if t.attempts > 0 {
		t.P.Note("Why: " + err.Error())
	}
}

// past says whether every subsystem in a step is past in this pass.
func (t *Tracker) past(s Step) bool {
	for _, i := range t.members[s] {
		if i >= t.next {
			return false
		}
	}
	return true
}

func (t *Tracker) flush() {
	for _, s := range Steps {
		if t.shown[s] {
			continue
		}
		if !t.past(s) {
			return
		}
		t.show(s)
	}
}

func (t *Tracker) show(s Step) {
	t.shown[s] = true
	if err := t.failures[s]; err != nil {
		t.P.Step(s, s.Label(), Failed, err.Error())
		return
	}
	label := s.Label()
	if s == Forwarding && t.Forwarding != nil {
		label = forwardingLabel(t.Forwarding())
	}
	t.P.Step(s, label, OK, "")
}

func forwardingLabel(v4, v6 bool, err error) string {
	switch {
	case err != nil:
		return "Forwarding, which the kernel won't say: " + err.Error()
	case v4 && v6:
		return "Forwarding on"
	case v4:
		return "Forwarding on, IPv4 only"
	case v6:
		return "Forwarding on, IPv6 only"
	}
	return "Forwarding off"
}

// KernelForwarding reads the kernel's forwarding switches under a /proc.
func KernelForwarding(proc string) func() (bool, bool, error) {
	return func() (bool, bool, error) {
		read := func(p string) (bool, error) {
			b, err := os.ReadFile(proc + "/sys/net/" + p)
			if err != nil {
				return false, err
			}
			return strings.TrimSpace(string(b)) == "1", nil
		}
		v4, err := read("ipv4/ip_forward")
		if err != nil {
			return false, false, err
		}
		v6, err := read("ipv6/conf/all/forwarding")
		return v4, v6, err
	}
}
