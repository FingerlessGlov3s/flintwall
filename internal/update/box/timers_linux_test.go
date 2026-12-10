//go:build linux

package box

import (
	"os"
	"path/filepath"
	"testing"
)

// wdtTree makes /sys/class/watchdog as the reference box shows it: watchdogN, each with a device
// link to its driver's module when the driver registered one (iTCO_wdt does, it87_wdt doesn't).
func wdtTree(t *testing.T, timers map[string]string) string {
	t.Helper()
	d := t.TempDir()
	sys := filepath.Join(d, "class", "watchdog")
	for name, module := range timers {
		w := filepath.Join(sys, name)
		if err := os.MkdirAll(w, 0o755); err != nil {
			t.Fatal(err)
		}
		if module == "" {
			continue
		}
		drv := filepath.Join(d, "devices", name, "driver")
		if err := os.MkdirAll(drv, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(d, "module", module), filepath.Join(drv, "module")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(d, "devices", name), filepath.Join(w, "device")); err != nil {
			t.Fatal(err)
		}
	}
	return sys
}

// The self-test arms the named driver's timer and no other (A-1952). On the reference box the
// chipset's timer (watchdog0, iTCO_wdt) came first in sysfs, and was armed when the Super I/O's
// (it87_wdt, no device link) was asked for. The independent fact is which module made each timer.
func TestTimerOfArmsTheNamedDriversTimer(t *testing.T) {
	// Both loaded, as the boot's feeder leaves them: the module's own timer is found by its link.
	both := wdtTree(t, map[string]string{"watchdog0": "iTCO_wdt", "watchdog1": ""})
	if got, err := timerOf(both, "iTCO_wdt"); err != nil || got != "watchdog0" {
		t.Errorf("iTCO_wdt with both loaded: %q, %v; want watchdog0", got, err)
	}
	// it87_wdt with iTCO_wdt still there: watchdog1 is the only timer with no link, so it is it87's.
	// The bug armed watchdog0 here.
	if got, err := timerOf(both, "it87_wdt"); err != nil || got != "watchdog1" {
		t.Errorf("it87_wdt with iTCO_wdt loaded too: %q, %v; want watchdog1, never iTCO_wdt's watchdog0", got, err)
	}
	// After the self-test unloads the others: it87_wdt's timer alone.
	alone := wdtTree(t, map[string]string{"watchdog0": ""})
	if got, err := timerOf(alone, "it87_wdt"); err != nil || got != "watchdog0" {
		t.Errorf("it87_wdt alone: %q, %v; want watchdog0", got, err)
	}
	// Refusals: a module whose timer isn't there, and two timers with no link, which can't be told apart.
	if got, err := timerOf(wdtTree(t, map[string]string{"watchdog0": "iTCO_wdt"}), "it87_wdt"); err == nil {
		t.Errorf("it87_wdt with only iTCO_wdt's timer: took %q, want a refusal", got)
	}
	if got, err := timerOf(wdtTree(t, map[string]string{"watchdog0": "", "watchdog1": ""}), "it87_wdt"); err == nil {
		t.Errorf("two timers with no link: took %q, want a refusal", got)
	}
	if got, err := timerOf(wdtTree(t, nil), "it87_wdt"); err == nil {
		t.Errorf("no timer at all: took %q, want a refusal", got)
	}
}
