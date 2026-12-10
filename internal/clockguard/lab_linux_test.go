//go:build linux

package clockguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testclock"
)

// The lab's checks of the stored hold on a VM of its own, with the real wall clock stepped, the real boot id and boot
// clock, and the real /run (run with FW_LAB_STEP_CLOCK=1 as root). Each deny has its positive control.

func labCuts(g *Guard) map[string]bool {
	return map[string]bool{
		"the connection log": g.AllowFrom("the connection log", 1, 2, 1<<30),
		"the snapshots":      g.AllowFrom("the snapshots", 40, 50, 1<<30),
		"the audit log":      g.AllowFrom("the audit log", 50, 100, 1),
	}
}

func labAll(t *testing.T, g *Guard, want bool, what string) {
	t.Helper()
	for k, v := range labCuts(g) {
		if v != want {
			t.Errorf("%s: %s allowed=%v, want %v", what, k, v, want)
		}
	}
}

// A real step of two years, a restart of the core (a new guard on the same store, the same boot), and the clock put
// back. Control before the step: everything is allowed.
func TestLabRealStepAndARestartInTheSameBoot(t *testing.T) {
	if _, _, ok := BootNow(); !ok {
		t.Skip("no boot clock")
	}
	dir := t.TempDir()
	store := filepath.Join(dir, "clockguard.json")
	held := filepath.Join(dir, "run", "clock-held")
	g1 := NewReal()
	g1.SetStore(store)
	g1.SetHeldFile(held)
	g1.Check()
	labAll(t, g1, true, "control, before the step")
	restore := testclock.StepSystemClock(t, 2*365*24*time.Hour)
	g1.Check()
	labAll(t, g1, false, "after a real step")
	if _, err := os.Stat(held); err != nil {
		t.Errorf("no held file while held: %v", err)
	}
	// The restart: a new guard, a new process's monotonic clock, the same boot.
	g2 := NewReal()
	g2.SetStore(store)
	g2.SetHeldFile(held)
	labAll(t, g2, false, "after the restart")
	if r := strings.Join(g2.Reasons(), ";"); !strings.Contains(r, "moved forward") {
		t.Errorf("the reason: %q", r)
	}
	// Control: the clock put back ends it, on a guard that restarted again.
	restore()
	g3 := NewReal()
	g3.SetStore(store)
	g3.SetHeldFile(held)
	labAll(t, g3, true, "control: the clock put back, after another restart")
	if _, err := os.Stat(held); err == nil {
		t.Error("the held file is still there with nothing held")
	}
}

// Phase 1 makes the hold on the real clock, in a store that outlives the test, and puts the clock back. Phase 2
// runs after a reboot of the VM: the record is from another boot, the boot's clock is unchecked until the marker is
// made, and the cuts are held; with the marker they go. FW_LAB_PHASE=1 or 2, FW_LAB_STORE the file.
func TestLabRebootKeepsTheHold(t *testing.T) {
	phase, store := os.Getenv("FW_LAB_PHASE"), os.Getenv("FW_LAB_STORE")
	if phase == "" || store == "" {
		t.Skip("the two phases around a reboot: FW_LAB_PHASE and FW_LAB_STORE")
	}
	marker := store + ".checked"
	g := NewReal()
	g.SetTrust(func() bool { _, err := os.Stat(marker); return err == nil })
	switch phase {
	case "1":
		os.Remove(marker)
		os.Remove(store)
		g.SetStore(store)
		g.Check()
		labAll(t, g, true, "phase 1 control")
		restore := testclock.StepSystemClock(t, 2*365*24*time.Hour)
		g.Check()
		labAll(t, g, false, "phase 1, stepped")
		restore()
		if b, err := os.ReadFile(store); err != nil || !strings.Contains(string(b), `"hold"`) {
			t.Fatalf("no hold in the store: %v %s", err, b)
		}
	case "2":
		g.SetStore(store)
		labAll(t, g, false, "phase 2, after the reboot, boot clock unchecked")
		if r := strings.Join(g.Reasons(), ";"); !strings.Contains(r, "not been checked against a time source") {
			t.Errorf("the reason does not say which: %q", r)
		}
		if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		labAll(t, g, true, "phase 2 control: the boot's clock is checked")
		os.Remove(marker)
	default:
		t.Fatalf("phase %q", phase)
	}
}
