//go:build linux

package dhcpd

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// inOwnNetns makes sure the test runs in a network namespace of its own, so it never touches the
// host's routes. Already in one (FLINTWALL_NETNS=1, as under `unshare -rn`) it returns false and
// the test goes on. As root it adds a named namespace, runs this test in it with `ip netns exec`
// and reports the outcome, returning true: the caller returns. Otherwise it skips, saying why.
func inOwnNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("FLINTWALL_NETNS") == "1" {
		return false
	}
	testenv.NeedRoot(t, "needs a network namespace of its own: run as root (a named namespace is made), or the test binary under unshare -rn with FLINTWALL_NETNS=1")
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs a network namespace of its own, and there is no ip command to make one")
	}
	name := fmt.Sprintf("fwpd%d", os.Getpid())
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

// pdLab makes a dummy link in the network namespace the test is in (see inOwnNetns) and returns a
// channel of the route notifications for protocol 16.
func pdLab(t *testing.T) (<-chan netlink.RouteUpdate, func()) {
	t.Helper()
	l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "pd0"}}
	if err := netlink.LinkAdd(l); err != nil {
		t.Skip("no dummy link here: ", err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	ch, done := make(chan netlink.RouteUpdate, 1<<16), make(chan struct{})
	if err := netlink.RouteSubscribe(ch, done); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	return ch, func() { close(done) }
}

// drain counts the RTM_NEWROUTE notifications for protocol 16 that are waiting.
func drain(ch <-chan netlink.RouteUpdate) (added, deleted int) {
	time.Sleep(200 * time.Millisecond)
	for {
		select {
		case u := <-ch:
			if int(u.Route.Protocol) != protoDHCP {
				continue
			}
			if u.Type == unix.RTM_NEWROUTE {
				added++
			} else if u.Type == unix.RTM_DELROUTE {
				deleted++
			}
		default:
			return
		}
	}
}

func pdLeases(n int, router string) []Lease {
	var out []Lease
	for i := 0; i < n; i++ {
		out = append(out, Lease{Family: 6, Type: "prefix", State: "bound", Address: fmt.Sprintf("2001:db8:%x:%x::/64", i>>8, i&0xff), Iface: "pd0", Router: router})
	}
	return out
}

// Delegation routes are put in once, not again on every pass that changes nothing. The
// controls: the first pass adds every one, a changed router changes exactly that route, a withdrawn
// lease deletes exactly its route, and a route removed behind the core's back is put back (the
// kernel's truth, as the 15 s resync was for). IPv6 only: delegations are.
func TestDelegationRoutesAreNotReassertedWhenNothingChanged(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ch, stop := pdLab(t)
	defer stop()
	n := 200
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_PD_ROUTES")); err == nil && v > 0 {
		n = v
	}
	p := newPDRoutes(nil)
	leases := pdLeases(n, "fe80::1")

	t0 := time.Now()
	p.follow(leases)
	first := time.Since(t0)
	if added, _ := drain(ch); added != n {
		t.Fatalf("first pass: %d routes added, want %d", added, n)
	}
	passes := 5
	t0 = time.Now()
	for i := 0; i < passes; i++ {
		p.follow(leases)
	}
	per := time.Since(t0) / time.Duration(passes)
	added, _ := drain(ch)
	t.Logf("%d routes: first pass %v; unchanged pass %v; %d notifications over %d unchanged passes", n, first, per, added, passes)
	if added != 0 {
		t.Errorf("%d route notifications over %d passes that changed nothing", added, passes)
	}

	moved := append([]Lease(nil), leases...)
	moved[3].Router = "fe80::2"
	p.follow(moved)
	if added, deleted := drain(ch); added != 1 || deleted > 1 {
		t.Errorf("one router changed: %d added, %d deleted, want 1 added", added, deleted)
	}
	p.follow(moved[:n-1])
	if added, deleted := drain(ch); added != 0 || deleted != 1 {
		t.Errorf("one lease withdrawn: %d added, %d deleted, want 1 deleted", added, deleted)
	}

	// Removed behind the core's back: the next pass puts it back.
	l, _ := netlink.LinkByName("pd0")
	rs, _ := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: l.Attrs().Index, Protocol: protoDHCP}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
	if len(rs) == 0 {
		t.Fatal("no routes to remove")
	}
	if err := netlink.RouteDel(&rs[0]); err != nil {
		t.Fatal(err)
	}
	drain(ch)
	// Before the next look at the kernel the missing route is not made; at it, it is, and only it.
	p.follow(moved[:n-1])
	if added, _ := drain(ch); added != 0 {
		t.Errorf("before the next look at the kernel, %d routes were made", added)
	}
	p.verified = time.Time{}
	p.follow(moved[:n-1])
	if added, _ := drain(ch); added != 1 {
		t.Errorf("a route removed behind the core's back: %d added at the next look, want 1", added)
	}
	// A look that finds every route there makes none.
	p.verified = time.Time{}
	t0 = time.Now()
	p.follow(moved[:n-1])
	t.Logf("a pass that looks at the kernel: %v", time.Since(t0))
	if added, _ := drain(ch); added != 0 {
		t.Errorf("a look at the kernel that found every route made %d again", added)
	}
}
