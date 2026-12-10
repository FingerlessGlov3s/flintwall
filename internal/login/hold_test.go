package login

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fixedClock(s float64) func() (float64, error) { return func() (float64, error) { return s, nil } }

// T-UPD-KEEPAUTH-6 (A-1940): a hold holds until its deadline by the boot clock and no longer; a file
// that can't be read holds (fail closed) to HoldUnreadableUntil; no clock holds; no file is no hold,
// the control.
func TestHoldStates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "login-hold")
	if h := ReadHold(path, fixedClock(10)); h.State != NotHeld {
		t.Fatalf("no file: %+v", h)
	}
	set, h, err := SetHold(path, "core", fixedClock(10.7))
	if err != nil || !set || h.Until != 10+HoldSeconds {
		t.Fatalf("set: %v %v %+v", set, err, h)
	}
	if h := ReadHold(path, fixedClock(10+HoldSeconds-1)); h.State != Held || h.SetBy != "core" {
		t.Fatalf("a second before its deadline: %+v", h)
	}
	if h := ReadHold(path, fixedClock(10+HoldSeconds)); h.State != Lapsed {
		t.Fatalf("at its deadline: %+v", h)
	}
	if h := ReadHold(path, func() (float64, error) { return 0, errors.New("no clock") }); h.State != Held || h.Bad == "" {
		t.Fatalf("no clock: %+v", h)
	}
	for _, bad := range []string{"", "until=soon\n", "set-by=boot\n", "until=-5\n"} {
		os.WriteFile(path, []byte(bad), 0o644)
		if h := ReadHold(path, fixedClock(HoldUnreadableUntil-1)); h.State != Held || h.Bad == "" {
			t.Fatalf("%q before the bound: %+v", bad, h)
		}
		if h := ReadHold(path, fixedClock(HoldUnreadableUntil)); h.State != Lapsed {
			t.Fatalf("%q at the bound: %+v", bad, h)
		}
	}
	// The boot's own line, as keepauth_hold writes it.
	os.WriteFile(path, []byte("until=135\nset-by=boot\n"), 0o644)
	if h := ReadHold(path, fixedClock(134.9)); h.State != Held || h.Until != 135 || h.SetBy != "boot" {
		t.Fatalf("the boot's: %+v", h)
	}
}

// A core that starts again keeps the deadline it finds, held or run out, so a core restarting in a
// loop can't keep the box shut; lifting removes it and reports it as it was.
func TestSetHoldKeepsTheDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login-hold")
	os.WriteFile(path, []byte("until=135\nset-by=boot\n"), 0o644)
	set, h, err := SetHold(path, "core", fixedClock(100))
	if err != nil || set || h.Until != 135 || h.SetBy != "boot" {
		t.Fatalf("over the boot's: %v %v %+v", set, err, h)
	}
	set, h, err = SetHold(path, "core", fixedClock(500))
	if err != nil || set || h.State != Lapsed || h.Until != 135 {
		t.Fatalf("over one run out: %v %v %+v", set, err, h)
	}
	if data, _ := os.ReadFile(path); string(data) != "until=135\nset-by=boot\n" {
		t.Fatalf("the file changed: %q", data)
	}
	h, err = LiftHold(path, fixedClock(140))
	if err != nil || h.State != Lapsed {
		t.Fatalf("lift: %v %+v", err, h)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still there: %v", err)
	}
	if h, err := LiftHold(path, fixedClock(140)); err != nil || h.State != NotHeld {
		t.Fatalf("lifting none: %v %+v", err, h)
	}
}
