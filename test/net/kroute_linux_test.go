//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	krt "flintwall.org/flintwall/internal/recon/kroute"
	"flintwall.org/flintwall/internal/recon/l2tp"
)

// TestKrouteDump is T-NET-ROUTEDUMP (ROUTE-DUMPS-1): the whole-table reads of the L2TP underlay check, the router
// advertisement default check, the DHCPv6 route check and the relay's conflict check use the kernel's own table and protocol
// filter and a keep function, in internal/recon/kroute. In a namespace with a table of routes of two tables and two
// protocols, each answer is compared with the netlink library's own filtered list (the independent reading), and a
// control with another table or address shows the comparison can differ. FW_ES_MEASURE_ROUTES=<n> makes the table n IPv6
// routes and logs what a read costs against the library's, which is the measurement the entry asks for.
func TestKrouteDump(t *testing.T) {
	n := 2000
	if v := os.Getenv("FW_ES_MEASURE_ROUTES"); v != "" {
		fmt.Sscan(v, &n)
	}
	ns := newNS(t, "kr")
	ns.IP("link", "add", "d0", "type", "dummy")
	ns.IP("link", "set", "d0", "up")
	ns.IP("addr", "add", "192.0.2.1/24", "dev", "d0")
	ns.IP("-6", "addr", "add", "2001:db8:9::1/64", "dev", "d0", "nodad")
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "route add 2001:db8:%x:%x::/64 dev d0\n", 0x1000+i/60000, i%60000)
	}
	fmt.Fprintf(&b, "route add 2001:db8:77::/64 dev d0 table 100\nroute add 2001:db8:78::/64 dev d0 proto dhcp\nroute add 2001:db8:78:1::/64 via 2001:db8:9::2 dev d0 proto dhcp\n")
	fmt.Fprintf(&b, "route add default via 2001:db8:9::2 dev d0 metric 600\nroute add 2001:db8:79::1/128 dev d0 table 100\nroute add default via 2001:db8:9::3 dev d0 table 100 metric 700\n")
	cmd := exec.Command("ip", "netns", "exec", ns.Name, "ip", "-6", "-batch", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ip -batch: %v %s", err, out)
	}
	if os.Getenv("FW_ES_MEASURE_ROUTES") != "" {
		// The IPv4 table as big as the scaling lab's (four times the IPv6 routes: 1,000,000 against 250,000).
		var b4 strings.Builder
		for i := 0; i < 4*n; i++ {
			a := 0x0B000000 + i
			fmt.Fprintf(&b4, "route add %d.%d.%d.%d/32 dev d0\n", a>>24&255, a>>16&255, a>>8&255, a&255)
		}
		cmd4 := exec.Command("ip", "netns", "exec", ns.Name, "ip", "-4", "-batch", "-")
		cmd4.Stdin = strings.NewReader(b4.String())
		if out, err := cmd4.CombinedOutput(); err != nil {
			t.Fatalf("ip -4 -batch: %v %s", err, out)
		}
	}
	ns.IP("route", "add", "192.0.2.99/32", "dev", "d0", "table", "100")
	ns.IP("-6", "route", "add", "2001:db8:79::1/128", "dev", "d0", "table", "100", "metric", "5")
	inNS(t, ns, func() {
		// The table and protocol filter: the kernel's answer against the library's.
		ref, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: 16}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := krt.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, 16, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(ref) != 2 || len(got) != len(ref) {
			t.Errorf("main table, protocol dhcp: the library reads %d routes, the kernel's filter %d (2 were made)", len(ref), len(got))
		}
		other, _ := krt.Dump(unix.AF_INET6, 100, 16, nil)
		if len(other) != 0 {
			t.Errorf("table 100 has %d dhcp routes, none were made (the control for the table filter)", len(other))
		}
		t100, _ := krt.Dump(unix.AF_INET6, 100, 0, nil)
		refT, _ := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
		if len(t100) == 0 || len(t100) != len(refT) {
			t.Errorf("table 100: the library reads %d routes, the kernel's filter %d", len(refT), len(t100))
		}
		// A default route's next hops, as the library reads them.
		defs, _ := krt.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, 0, func(m []byte) bool { return m[1] == 0 && m[7] == unix.RTN_UNICAST })
		if len(defs) != 1 {
			t.Fatalf("%d default routes in the main table, want 1", len(defs))
		}
		hops := krt.Hops(defs[0])
		if len(hops) != 1 || hops[0].Gw.String() != "2001:db8:9::2" {
			t.Errorf("the default route's hops %+v, want a gateway of 2001:db8:9::2", hops)
		}
		if l, _ := netlink.LinkByName("d0"); l == nil || hops[0].Index != l.Attrs().Index {
			t.Errorf("the default route's interface index %d is not d0's", hops[0].Index)
		}
		// l2tp's underlay check finds a host route in another table, and not an address nothing routes.
		for _, c := range []struct {
			addr string
			want bool
		}{{"192.0.2.99", true}, {"192.0.2.98", false}, {"2001:db8:79::1", true}, {"2001:db8:79::2", false}, {"2001:db8:77::", false}} {
			if g := l2tp.HostRoute(netip.MustParseAddr(c.addr)); g != c.want {
				t.Errorf("HostRoute(%s) = %v, want %v", c.addr, g, c.want)
			}
		}
		// What a read costs, the library's way and this one, for the routes of this size.
		if os.Getenv("FW_ES_MEASURE_ROUTES") != "" {
			timeit := func(f func()) time.Duration {
				best := time.Hour
				for i := 0; i < 3; i++ {
					t0 := time.Now()
					f()
					if d := time.Since(t0); d < best {
						best = d
					}
				}
				return best
			}
			lib := timeit(func() {
				netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
			})
			hr := timeit(func() { l2tp.HostRoute(netip.MustParseAddr("2001:db8:79::1")) })
			tp := timeit(func() { krt.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, 16, nil) })
			libTP := timeit(func() {
				netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: 16}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
			})
			def := timeit(func() {
				krt.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, 0, func(m []byte) bool { return m[1] == 0 && m[7] == unix.RTN_UNICAST })
			})
			libDef := timeit(func() {
				netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
			})
			lib4 := timeit(func() {
				netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
			})
			hr4 := timeit(func() { l2tp.HostRoute(netip.MustParseAddr("192.0.2.99")) })
			t.Logf("%d IPv4 routes: library whole dump %s; HostRoute %s", 4*n, lib4.Round(time.Millisecond), hr4.Round(time.Millisecond))
			t.Logf("%d IPv6 routes: library whole dump %s; HostRoute %s; main+dhcp filter %s (library %s); default routes of main %s (library %s)",
				n, lib.Round(time.Millisecond), hr.Round(time.Millisecond), tp.Round(time.Millisecond), libTP.Round(time.Millisecond), def.Round(time.Millisecond), libDef.Round(time.Millisecond))
		}
	})
	if t.Failed() {
		t.Logf("%s", ns.IP("-6", "route", "show", "table", "all", "proto", "dhcp"))
	}
}
