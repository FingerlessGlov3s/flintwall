//go:build linux

package tool

import (
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/testenv"
)

func ipRules(t *testing.T, fam string) string {
	t.Helper()
	out, err := exec.Command("ip", fam, "rule", "show").CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s rule show: %v: %s", fam, err, out)
	}
	return string(out)
}

// The temporary rules of a table= run that the core did not outlive are removed by the next
// check, both families, and the rules of a run still going, and a rule of the same shape in another
// band, are not. The reading is `ip rule`, not the code's own list. Needs root: runs in a scratch
// network namespace.
func TestStaleToolRulesAreSwept(t *testing.T) {
	testenv.NeedRoot(t, "for a network namespace")
	runtime.LockOSThread() // never unlocked: the thread ends with the test, and the namespace with it
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("cannot make a network namespace:", err)
	}
	s := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	// Two runs by a table (slots 0 and 1), whose core was stopped: a rule for each family, and the
	// reply rule for IPv4.
	t4, t6 := netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("2001:db8::77")
	for _, tc := range []struct {
		target netip.Addr
		table  uint32
	}{{t4, 101}, {t6, 102}} {
		if _, _, err := s.routeByTable(tc.target, tc.table); err != nil {
			t.Fatal(err)
		}
	}
	// A crash: the rules stay and the core forgets the slots.
	s.mu.Lock()
	s.slots = [toolSlots]bool{}
	s.mu.Unlock()
	// A run that is going now holds slot 2: its rule must survive the sweep (the control).
	s.mu.Lock()
	s.slots[2] = true
	s.mu.Unlock()
	if err := netdev.ToolRule(true, 4, toolPref(2), 0xc0000000, toolMask, 103); err != nil {
		t.Fatal(err)
	}
	// And a rule shaped like the tools' in the announced prefixes' band (the control).
	if err := netdev.ToolRule(true, 4, 905, 0x80000000, toolMask, 104); err != nil {
		t.Fatal(err)
	}
	before4, before6 := ipRules(t, "-4"), ipRules(t, "-6")
	for _, want := range []string{"lookup 101", "lookup 103", "lookup 104", "to 192.0.2.77 iif lo lookup 101"} {
		if !strings.Contains(before4, want) {
			t.Fatalf("before the sweep the IPv4 rules lack %q, so this says nothing:\n%s", want, before4)
		}
	}
	if !strings.Contains(before6, "lookup 102") {
		t.Fatalf("before the sweep the IPv6 rules lack the run's rule:\n%s", before6)
	}
	s.sweepRules()
	after4, after6 := ipRules(t, "-4"), ipRules(t, "-6")
	for _, gone := range []string{"lookup 101"} {
		if strings.Contains(after4, gone) {
			t.Errorf("a stale IPv4 rule is left (%s):\n%s", gone, after4)
		}
	}
	if strings.Contains(after6, "lookup 102") {
		t.Errorf("a stale IPv6 rule is left:\n%s", after6)
	}
	for _, kept := range []string{"lookup 103", "lookup 104"} {
		if !strings.Contains(after4, kept) {
			t.Errorf("the sweep removed a rule it must keep (%s):\n%s", kept, after4)
		}
	}
	// A new run in a slot whose preference holds a stale rule of another table clears it first.
	s.mu.Lock()
	s.slots[2] = false
	s.mu.Unlock()
	if err := netdev.ToolRule(true, 4, toolPref(0), 0x80000000, toolMask, 105); err != nil {
		t.Fatal(err)
	}
	_, done, err := s.routeByTable(netip.MustParseAddr("192.0.2.99"), 106)
	if err != nil {
		t.Fatal(err)
	}
	if got := ipRules(t, "-4"); strings.Contains(got, "lookup 105") || !strings.Contains(got, "lookup 106") {
		t.Errorf("a new run should replace the stale rule in its slot:\n%s", got)
	}
	done()
	if got := ipRules(t, "-4"); strings.Contains(got, "lookup 106") || !strings.Contains(got, "lookup 104") {
		t.Errorf("a run's own cleanup, and the control left alone:\n%s", got)
	}
}
