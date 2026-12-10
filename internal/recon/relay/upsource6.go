package relay

import "net/netip"

// upSource6 is the address the DHCPv6 relay binds its upstream socket to: the source the kernel
// would use toward the first server when that is a global or unique-local address, and the
// wildcard otherwise. A link-local source can't be bound with no device (the bind has no scope
// and fails), and the kernel picks one while the box's global address is still tentative or
// absent, so it is never bound.
func upSource6(servers []netip.Addr, toward func(netip.Addr) netip.Addr) netip.Addr {
	if len(servers) == 0 || servers[0].IsMulticast() || servers[0].IsLinkLocalUnicast() {
		return netip.IPv6Unspecified()
	}
	s := toward(servers[0])
	if !s.IsValid() || !s.Is6() || s.IsLinkLocalUnicast() || s.IsUnspecified() || s.IsLoopback() {
		return netip.IPv6Unspecified()
	}
	return s
}
