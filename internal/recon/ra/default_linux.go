//go:build linux

package ra

import (
	"fmt"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"

	"flintwall.org/flintwall/internal/recon/kroute"
	"golang.org/x/sys/unix"
)

// default6 reads the kernel's IPv6 default routes in a table. Only a unicast route with a
// next hop that's up counts: a terminal blackhole, unreachable or prohibit route is how a table
// fails closed, and a route whose link is down carries nothing (A-307).
func default6(table uint32) (bool, string) {
	has, why, err := readDefault6(table)
	lastDefault.mu.Lock()
	defer lastDefault.mu.Unlock()
	if err == nil {
		if lastDefault.by == nil {
			lastDefault.by = map[uint32]lastAnswer{}
		}
		lastDefault.by[table] = lastAnswer{has, why}
		return has, why
	}
	// A failed read is not "no default route": advertising a router lifetime of 0 would make
	// every host drop the box. Keep the last answer that worked, and say the read failed.
	if prev, ok := lastDefault.by[table]; ok {
		return prev.has, "can't read table, keeping the last answer (" + prev.why + "): " + err.Error()
	}
	return false, "can't read table: " + err.Error()
}

// readDefault6 is a variable so a test can make the kernel read fail.
var readDefault6 = default6Read

type lastAnswer struct {
	has bool
	why string
}

var lastDefault struct {
	mu sync.Mutex
	by map[uint32]lastAnswer
}

func default6Read(table uint32) (bool, string, error) {
	// The kernel is asked for the table, and only default unicast routes are looked at in full (ROUTE-DUMPS-1).
	routes, err := kroute.Dump(unix.AF_INET6, table, 0, func(m []byte) bool { return m[1] == 0 && m[7] == unix.RTN_UNICAST })
	if err != nil {
		return false, "", err
	}
	for _, m := range routes {
		hops := []string{}
		for _, h := range kroute.Hops(m) {
			if h.Flags&(unix.RTNH_F_LINKDOWN|unix.RTNH_F_DEAD) == 0 {
				gw := ""
				if h.Gw.IsValid() {
					gw = h.Gw.String()
				}
				hops = append(hops, hop(gw, h.Index))
			}
		}
		if len(hops) > 0 {
			return true, strings.Join(hops, ", "), nil
		}
	}
	return false, "none", nil
}

func hop(gw string, index int) string {
	dev := fmt.Sprint(index)
	if l, err := netlink.LinkByIndex(index); err == nil {
		dev = l.Attrs().Name
	}
	if gw == "" || gw == "<nil>" {
		return "dev " + dev
	}
	return "via " + gw + " dev " + dev
}
