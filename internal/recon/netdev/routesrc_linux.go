//go:build linux

package netdev

import (
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RouteSource is the source address the kernel's route lookup picks for a destination, or the zero address when there
// is no route, the destination is the box's own, or the kernel names none. It is what an unbound connection to the
// destination would send from, so a BGP session can be bound to what the status shows (BGP-AUTOSRC-1).
func RouteSource(dst netip.Addr) netip.Addr {
	// A default route is not a route to the neighbour: when the neighbour's own route goes, the lookup falls to it and
	// would name the uplink's address, which the session would then be rewritten to and back. The route the
	// FIB matches is read first, as a plain route get only says where the packet would go.
	if ms, err := netlink.RouteGetWithOptions(net.IP(dst.AsSlice()), &netlink.RouteGetOptions{FIBMatch: true}); err != nil || len(ms) == 0 || isDefaultRoute(ms[0]) {
		return netip.Addr{}
	}
	rs, err := netlink.RouteGet(net.IP(dst.AsSlice()))
	if err != nil || len(rs) == 0 || rs[0].Type == unix.RTN_LOCAL {
		return netip.Addr{}
	}
	a, ok := netip.AddrFromSlice(rs[0].Src)
	if !ok || a.IsUnspecified() {
		return netip.Addr{}
	}
	return a.Unmap()
}

// isDefaultRoute says a route matches every address: no destination, or one of length 0.
func isDefaultRoute(r netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0
}
