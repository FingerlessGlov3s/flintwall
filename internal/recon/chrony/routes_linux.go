//go:build linux

package chrony

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
)

// routeSig is the kernel's answer for the route to each address, for telling whether a source's route
// moved: one lookup each, so nothing is proportional to the size of the tables. The probe
// addresses stand for a source chronyd resolves itself and has not yet given an address: the documentation
// address of each family has no route but the default's, where nothing routes it of its own. The
// addresses chronyd holds for such a source are asked for themselves.
func routeSig(addrs []netip.Addr, probes bool) string {
	if probes {
		addrs = append(append([]netip.Addr(nil), addrs...), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"))
	}
	var b strings.Builder
	for _, a := range addrs {
		// A link-local address is answered for its own interface, as chronyd sends it.
		var rs []netlink.Route
		var err error
		if z := a.Zone(); z != "" {
			var ifc *net.Interface
			if ifc, err = net.InterfaceByName(z); err == nil {
				rs, err = netlink.RouteGetWithOptions(net.IP(a.AsSlice()), &netlink.RouteGetOptions{OifIndex: ifc.Index})
			}
		} else {
			rs, err = netlink.RouteGet(net.IP(a.AsSlice()))
		}
		if err != nil || len(rs) == 0 {
			fmt.Fprintf(&b, "%s none\n", a)
			continue
		}
		r := rs[0]
		fmt.Fprintf(&b, "%s gw=%s oif=%d src=%s table=%d type=%d\n", a, r.Gw, r.LinkIndex, r.Src, r.Table, r.Type)
	}
	return b.String()
}
