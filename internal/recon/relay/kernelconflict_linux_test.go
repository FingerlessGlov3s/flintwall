//go:build linux

package relay

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// inOwnNetns runs the test again in a network namespace of its own (as root), so it never touches the host's routes.
func inOwnNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("FLINTWALL_NETNS") == "1" {
		return false
	}
	testenv.NeedRoot(t, "needs a network namespace of its own: run as root")
	name := fmt.Sprintf("fwrl%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Skipf("can't make a network namespace: %v %s", err, out)
	}
	defer exec.Command("ip", "netns", "del", name).Run()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", name, self, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_NETNS=1")
	out, err := cmd.CombinedOutput()
	t.Logf("in %s:\n%s", name, out)
	if err != nil {
		t.Fatalf("the test failed in its network namespace: %v", err)
	}
	return true
}

func ip(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v %s", args, err, out)
	}
}

// TestKernelConflictReadsOnePrefix (ROUTE-DUMPS-1): a delegated prefix conflicts with a route to exactly it in the main table
// that is not the DHCP protocol's own, and with no other: a route of the same protocol, one to a longer prefix, one to
// the same prefix in another table, and none at all are the controls.
func TestKernelConflictReadsOnePrefix(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip(t, "link", "add", "rl0", "type", "dummy")
	ip(t, "link", "set", "rl0", "up")
	ip(t, "-6", "route", "add", "2001:db8:a::/64", "dev", "rl0", "proto", "static")
	ip(t, "-6", "route", "add", "2001:db8:b::/64", "dev", "rl0", "proto", "dhcp")
	ip(t, "-6", "route", "add", "2001:db8:c:1::/80", "dev", "rl0", "proto", "static")
	ip(t, "-6", "route", "add", "2001:db8:d::/64", "dev", "rl0", "proto", "static", "table", "100")
	for _, c := range []struct {
		prefix   string
		conflict bool
	}{{"2001:db8:a::/64", true}, {"2001:db8:b::/64", false}, {"2001:db8:c:1::/64", false}, {"2001:db8:d::/64", false}, {"2001:db8:e::/64", false}} {
		err := kernelConflict(netip.MustParsePrefix(c.prefix))
		if (err != nil) != c.conflict {
			t.Errorf("kernelConflict(%s) = %v, want a conflict: %v", c.prefix, err, c.conflict)
		}
	}
}
