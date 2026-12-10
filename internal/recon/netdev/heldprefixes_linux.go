package netdev

import (
	"encoding/binary"
	"fmt"
	"sort"

	"golang.org/x/sys/unix"
)

// heldKey keys the kept read of the IPv6 prefixes a delegation is checked against.
type heldKey struct{}

// heldKeep keeps the route messages a delegation could overlap: IPv6 unicast and null routes with a
// destination, and not a cached exception. A default route and the rest (multicast, anycast, local,
// broadcast) are left out before they are parsed.
func heldKeep(m []byte) bool {
	if len(m) < 12 || m[1] == 0 || binary.NativeEndian.Uint32(m[8:12])&unix.RTM_F_CLONED != 0 {
		return false
	}
	switch m[7] {
	case unix.RTN_UNICAST, unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
		return true
	}
	return false
}

// HeldPrefixes6 is every IPv6 prefix the kernel holds on any link or in any routing table, whoever put
// it there (the box, a router advertisement, PPP, a routing protocol), for the check on a DHCPv6
// delegation. The routes are the route readers' kept read: only the IPv6 table is dumped, only the
// messages worth keeping are parsed, and a read stands until a route message, a link or address
// event or an apply says it changed, so a lease event dumps nothing while the routes are quiet
// (A-2440). The addresses are one small dump.
func (k *Kernel) HeldPrefixes6() ([]HeldPrefix, error) {
	links, err := readLinks()
	if err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	routes, err := k.routeReads.fetch(&k.routeEv, heldKey{}, nil, func() ([]KernelRoute, error) {
		return listRoutesFams(links, heldKeep, []int{6}, nil)
	})
	if err != nil {
		return nil, err
	}
	addrs, err := readAddrs(links)
	if err != nil {
		return nil, fmt.Errorf("reading addresses: %w", err)
	}
	list := make([]AddrInfo, 0, len(addrs))
	for _, a := range addrs {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Addr+list[i].Iface < list[j].Addr+list[j].Iface })
	return heldFrom(routes, list), nil
}
