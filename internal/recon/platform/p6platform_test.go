package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A console the kernel's command line names, with no device on the machine, is an alarm the core raises,
// where /system/alarm shows it. The controls: the same command line with the device present raises none, the
// display's console and a name that is not a port are never an alarm, and no command line raises none.
func TestAConsoleWithNoDeviceIsAnAlarm(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		cmdline  string
		devices  []string
		wantKind []string
	}{
		{"a USB console that is not there", "root=x console=tty0 console=ttyUSB0,115200n8", []string{"tty0"}, []string{"console-missing:ttyUSB0"}},
		{"the same with the adapter plugged in", "root=x console=tty0 console=ttyUSB0,115200n8", []string{"tty0", "ttyUSB0"}, nil},
		{"two missing", "console=ttyS1,9600 console=ttyUSB2", nil, []string{"console-missing:ttyS1", "console-missing:ttyUSB2"}},
		{"one of two missing", "console=ttyS0,115200n8 console=ttyUSB1", []string{"ttyS0"}, []string{"console-missing:ttyUSB1"}},
		{"the display only", "console=tty0", nil, nil},
		{"a ttyACM console that is not there", "console=ttyACM0,115200n8", nil, []string{"console-missing:ttyACM0"}},
		{"the same with the device present", "console=ttyACM0,115200n8", []string{"ttyACM0"}, nil},
		{"named twice", "console=ttyUSB0 console=ttyUSB0,9600", nil, []string{"console-missing:ttyUSB0"}},
		{"no console", "root=x quiet", nil, nil},
	} {
		proc, dev := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(proc, "cmdline"), []byte(c.cmdline+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, d := range c.devices {
			if err := os.WriteFile(filepath.Join(dev, d), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		s := New(Options{Proc: proc, Sys: t.TempDir(), Dev: dev})
		var got []string
		for _, a := range s.Alerts(ctx, State{}) {
			got = append(got, a.Kind)
			if a.Severity != "error" || !strings.Contains(a.Detail, "no login") {
				t.Errorf("%s: the alarm %q reads %q (%s)", c.name, a.Kind, a.Detail, a.Severity)
			}
			if strings.Contains(a.Detail, "A-") {
				t.Errorf("%s: an id in the alarm's text: %q", c.name, a.Detail)
			}
		}
		if strings.Join(got, " ") != strings.Join(c.wantKind, " ") {
			t.Errorf("%s: alerts %v, want %v", c.name, got, c.wantKind)
		}
	}
}

// A-3299: Options.Cmdline replaces the proc directory's command line. The control: with it unset the proc one is read.
func TestCmdlineOptionReplacesProcs(t *testing.T) {
	proc, dev, other := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "cmdline")
	os.WriteFile(filepath.Join(proc, "cmdline"), []byte("console=ttyUSB0\n"), 0o644)
	os.WriteFile(other, []byte("console=tty0\n"), 0o644)
	kinds := func(o Options) int { return len(New(o).Alerts(context.Background(), State{})) }
	if n := kinds(Options{Proc: proc, Sys: t.TempDir(), Dev: dev}); n != 1 {
		t.Errorf("control: the proc command line raised %d alarms, want 1", n)
	}
	if n := kinds(Options{Proc: proc, Sys: t.TempDir(), Dev: dev, Cmdline: other}); n != 0 {
		t.Errorf("with the other file %d alarms, want 0", n)
	}
}

// The core-state answer of a caller whose request ended part way is given to that caller and not kept
// for the next, who gets a fresh run. The control: a whole answer is kept for the TTL, as before.
func TestACancelledCallersCoreStateIsNotKept(t *testing.T) {
	runs := 0
	s := New(Options{Sys: t.TempDir(), Proc: t.TempDir(), CoreState: "x"})
	s.statusTTL = time.Hour
	s.runCoreState = func(ctx context.Context, _ string) string {
		runs++
		if ctx.Err() != nil {
			return "" // what a script killed part way gives
		}
		return "NO FIREWALL IS LOADED"
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := s.coreStateOf(cancelled); got != "" || runs != 1 {
		t.Fatalf("the cancelled call: %q after %d runs", got, runs)
	}
	if got := s.coreStateOf(context.Background()); got != "NO FIREWALL IS LOADED" || runs != 2 {
		t.Errorf("the next caller got %q after %d runs: the empty answer was kept", got, runs)
	}
	// Control: the whole answer is kept for the TTL.
	if got := s.coreStateOf(context.Background()); got != "NO FIREWALL IS LOADED" || runs != 2 {
		t.Errorf("control: a whole answer was not kept: %q after %d runs", got, runs)
	}
}

// The kernel makes a node for a built-in port that has no UART behind it, so the alarm for a console
// with no device asks the port's type as well: 0 is no port. The control is the same node with a UART.
func TestAConsoleOnANodeWithNoUARTIsAnAlarm(t *testing.T) {
	for _, c := range []struct {
		typ  string
		want int
	}{{"0", 1}, {"4", 0}} {
		proc, dev, sys := t.TempDir(), t.TempDir(), t.TempDir()
		os.WriteFile(filepath.Join(proc, "cmdline"), []byte("console=tty0 console=ttyS9,115200n8\n"), 0o644)
		os.WriteFile(filepath.Join(dev, "tty0"), nil, 0o644)
		os.WriteFile(filepath.Join(dev, "ttyS9"), nil, 0o644)
		ttyAt(t, sys, "ttyS9", c.typ)
		got := New(Options{Proc: proc, Sys: sys, Dev: dev}).Alerts(context.Background(), State{})
		if len(got) != c.want {
			t.Errorf("type %s: %d alarms, want %d (%+v)", c.typ, len(got), c.want, got)
		}
	}
}
