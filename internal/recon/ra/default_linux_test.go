//go:build linux

package ra

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// inOwnNetns runs the test again in a network namespace of its own (as root), so it never touches the host's routes. It
// returns true in the first run, which has only reported the second's outcome.
func inOwnNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("FLINTWALL_NETNS") == "1" {
		return false
	}
	testenv.NeedRoot(t, "needs a network namespace of its own: run as root")
	name := fmt.Sprintf("fwra%d", os.Getpid())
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

// TestDefault6ReadsOneTable reads the IPv6 default routes of a table (ROUTE-DUMPS-1: the kernel is asked for the table).
// A default route in table 100 is seen when table 100 is asked for and not in the main table, which has none; a default
// through a link that is down does not count; a blackhole default does not count. Each answer has its control.
func TestDefault6ReadsOneTable(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip(t, "link", "add", "ra0", "type", "dummy")
	ip(t, "link", "set", "ra0", "up")
	ip(t, "-6", "addr", "add", "2001:db8:9::1/64", "dev", "ra0", "nodad")
	ip(t, "-6", "route", "add", "default", "via", "2001:db8:9::2", "dev", "ra0", "table", "100")
	if ok, via := default6(100); !ok || !strings.Contains(via, "via 2001:db8:9::2 dev ra0") {
		t.Errorf("table 100 has a default route and default6 says %v %q", ok, via)
	}
	if ok, via := default6(254); ok {
		t.Errorf("the main table has no default route and default6 says %v %q", ok, via)
	}
	ip(t, "-6", "route", "add", "default", "via", "2001:db8:9::3", "dev", "ra0", "metric", "5")
	if ok, via := default6(254); !ok || !strings.Contains(via, "via 2001:db8:9::3 dev ra0") {
		t.Errorf("the main table now has a default route and default6 says %v %q", ok, via)
	}
	ip(t, "-6", "route", "add", "blackhole", "default", "table", "200")
	if ok, via := default6(200); ok {
		t.Errorf("table 200 has only a blackhole default and default6 says %v %q", ok, via)
	}
	// A default through a port that has lost its carrier does not count: the kernel marks the route (linkdown) when it is
	// told to keep such routes, which a router with a failing uplink does. The other end of a pair going down is the carrier lost.
	exec.Command("sysctl", "-w", "net.ipv6.conf.all.ignore_routes_with_linkdown=1").Run()
	ip(t, "link", "add", "rv0", "type", "veth", "peer", "name", "rv1")
	ip(t, "link", "set", "rv0", "up")
	ip(t, "link", "set", "rv1", "up")
	ip(t, "-6", "route", "add", "default", "dev", "rv0", "table", "300")
	if ok, via := default6(300); !ok {
		t.Errorf("table 300 has a default route through a port with carrier and default6 says %v %q", ok, via)
	}
	ip(t, "link", "set", "rv1", "down")
	if ok, via := default6(300); ok {
		t.Errorf("the default's port has lost its carrier and default6 says %v %q", ok, via)
	}
}
