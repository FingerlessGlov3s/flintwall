package commit_test

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/bootsteps"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// consoles are a screen and a serial port, written to buffers.
type consoles map[string]*bytes.Buffer

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func (c consoles) open(dev string) (io.WriteCloser, error) { return nopCloser{c[dev]}, nil }

// stepsBox has stubs named as real subsystems, so each is in the step a real one is: the firewall
// and forwarding, whose failure is the whole box's, and addons, which fail alone. A new tracker and
// consoles come with each boot, as a new boot's core has.
type stepsBox struct {
	*testbox.Box
	fw, fwd, addon *stubSub
	screen, serial *bytes.Buffer
	state          string
}

func newStepsBox(t *testing.T) *stepsBox {
	t.Helper()
	s := &stepsBox{fw: &stubSub{name: "firewall"}, fwd: &stubSub{name: "forwarding"}, addon: &stubSub{name: "addon", alone: true}}
	s.Box = testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s.fw, s.fwd, s.addon}})
	a := s.Session("alice")
	s.Base(a)
	return s
}

// boot power-cycles the box with nothing applied, as a cold boot's kernel has nothing.
func (s *stepsBox) boot(t *testing.T) {
	t.Helper()
	s.screen, s.serial = &bytes.Buffer{}, &bytes.Buffer{}
	s.state = filepath.Join(t.TempDir(), "boot-steps")
	c := consoles{"tty1": s.screen, "ttyS0": s.serial}
	s.Options.BootSteps = &bootsteps.Tracker{
		P:          &bootsteps.Printer{Consoles: bootsteps.Consoles("console=tty0 console=ttyS0,115200n8"), Open: c.open, StateFile: s.state},
		Forwarding: func() (bool, bool, error) { return s.fwd.applied, s.fwd.applied, nil },
	}
	s.fw.applied, s.fwd.applied, s.addon.applied = false, false, false
	s.PowerCycle()
}

func plain(s string) string {
	for {
		i := strings.Index(s, "\033[")
		if i < 0 {
			return s
		}
		j := strings.IndexByte(s[i:], 'm')
		s = s[:i] + s[i+j+1:]
	}
}

// The steps' lines, in order, with the colour codes taken out.
func stepLines(out string) []string {
	var l []string
	for _, line := range strings.Split(plain(out), "\r\n") {
		if strings.HasPrefix(line, "[") {
			l = append(l, line)
		}
	}
	return l
}

// A normal boot: each step ok, in order, coloured on the screen and plain on serial, and the state file
// says so and that the boot's are shown. This is the positive control for the failures below.
func TestBootStepsOnANormalBoot(t *testing.T) {
	s := newStepsBox(t)
	s.boot(t)
	want := []string{"[  ok   ] Firewall loaded", "[  ok   ] Interfaces up", "[  ok   ] Forwarding on", "[  ok   ] Services started", "[  ok   ] Addons started"}
	if got := stepLines(s.serial.String()); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("serial:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := stepLines(s.screen.String()); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("screen: %q", got)
	}
	if strings.Contains(s.serial.String(), "\033") {
		t.Errorf("colour on serial: %q", s.serial.String())
	}
	if !strings.Contains(s.screen.String(), "\033[1;32m[  ok   ]\033[0m Firewall loaded") {
		t.Errorf("no green on the screen: %q", s.screen.String())
	}
	done, end := bootsteps.Recorded(s.state)
	if !end || len(done) != 5 || done[bootsteps.Addons] != bootsteps.OK {
		t.Errorf("state file: %v end=%v", done, end)
	}
	if strings.Contains(s.serial.String(), "failsafe") {
		t.Errorf("a normal boot spoke of failsafe: %q", s.serial.String())
	}
}

// What fails alone fails its step, red, and the rest of the box comes up: no failsafe.
func TestBootStepsAddonFailsAlone(t *testing.T) {
	s := newStepsBox(t)
	s.addon.fail = true
	s.boot(t)
	got := strings.Join(stepLines(s.serial.String()), "\n")
	for _, w := range []string{"[  ok   ] Firewall loaded", "[  ok   ] Forwarding on", "[  ok   ] Services started", "[ failed] Addons started: addon won't start"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "[  ok   ] Addons") || strings.Contains(s.serial.String(), "failsafe") {
		t.Errorf("addons ok, or failsafe:\n%s", s.serial.String())
	}
	if !strings.Contains(s.screen.String(), "\033[1;31m[ failed]\033[0m Addons started") {
		t.Errorf("not red on the screen: %q", s.screen.String())
	}
}

// The firewall failing is the whole box's: its step fails on both attempts, every step after it is
// failed, as none of it is in force, and the note says the box is in its failsafe state.
func TestBootStepsFirewallFails(t *testing.T) {
	s := newStepsBox(t)
	s.fw.fail = true
	s.boot(t)
	out := plain(s.serial.String())
	t.Logf("serial:\n%s", out)
	if n := strings.Count(out, "[ failed] Firewall loaded: firewall won't start"); n != 2 {
		t.Errorf("the firewall's failure %d times, want one per attempt:\n%s", n, out)
	}
	for _, w := range []string{"tries again, applying everything", "[ failed] Interfaces up", "[ failed] Forwarding on", "[ failed] Services started", "[ failed] Addons started",
		"The box is in its failsafe state", "Why: apply firewall: firewall won't start"} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in\n%s", w, out)
		}
	}
	if strings.Contains(out, "didn't load either") {
		t.Errorf("a failsafe that loaded said it didn't:\n%s", out)
	}
}

// A failsafe that doesn't load either isn't called the failsafe state: the note says it failed, and
// why. The boot above, whose failsafe loads, is the control.
func TestBootStepsFailsafeFailsToo(t *testing.T) {
	s := newStepsBox(t)
	s.fw.fail = true
	s.fw.failsafeErr = errors.New("nft refused the failsafe ruleset")
	s.boot(t)
	out := plain(s.serial.String())
	if !strings.Contains(out, "The failsafe state didn't load either: ") || !strings.Contains(out, "nft refused the failsafe ruleset") {
		t.Errorf("no failsafe failure:\n%s", out)
	}
	if strings.Contains(out, "The box is in its failsafe state") {
		t.Errorf("said the failsafe state is in force:\n%s", out)
	}
	if strings.Contains(out, "[  ok   ] Forwarding") || strings.Contains(out, "[  ok   ] Firewall") {
		t.Errorf("ok where nothing is:\n%s", out)
	}
	if _, end := bootsteps.Recorded(s.state); !end {
		t.Error("the state file doesn't say the boot's are shown")
	}
	if !strings.Contains(s.screen.String(), "\033[1;31m[ failed]\033[0m Firewall loaded") {
		t.Errorf("not red on the screen: %q", s.screen.String())
	}
}

// Forwarding's step says what the kernel has, not what the step is called: off is off.
func TestBootStepsForwardingSaysTheKernel(t *testing.T) {
	s := newStepsBox(t)
	s.boot(t)
	s.Options.BootSteps.(*bootsteps.Tracker).Forwarding = nil
	tr := &bootsteps.Tracker{P: &bootsteps.Printer{Consoles: []bootsteps.Console{{Dev: "ttyS0", Serial: true}}, Open: consoles{"ttyS0": s.serial}.open},
		Forwarding: func() (bool, bool, error) { return true, false, nil }}
	s.serial.Reset()
	s.Options.BootSteps = tr
	s.fw.applied, s.fwd.applied, s.addon.applied = false, false, false
	s.PowerCycle()
	if !strings.Contains(s.serial.String(), "Forwarding on, IPv4 only") {
		t.Errorf("%q", s.serial.String())
	}
}

// serial-color on gives serial the screen's colours; the normal boot above, with it off, is the control.
func TestBootStepsSerialColour(t *testing.T) {
	s := newStepsBox(t)
	a := s.Session("alice")
	c := s.Candidate(a)
	s.Set(a, c, system.ConsolePath, "", testbox.F{"serial-color": true})
	s.MustApply(a, c)
	s.boot(t)
	if !strings.Contains(s.serial.String(), "\033[1;32m[  ok   ]\033[0m Firewall loaded") {
		t.Errorf("no colour on serial with serial-color on: %q", s.serial.String())
	}
}

var _ commit.BootReporter = (*bootsteps.Tracker)(nil)
