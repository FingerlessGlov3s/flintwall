package wan

import "net/netip"

// UsableUnicast says whether an address can be a host's: not unspecified, loopback, multicast,
// link-local or broadcast, and not an IPv4-mapped IPv6 address.
func UsableUnicast(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is4() {
		if a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a.As4()[0] == 0 || a.As4()[0] >= 240 {
			return false
		}
	}
	return true
}

// Holds says whether one of own is exactly the address a.
func Holds(own []netip.Prefix, a netip.Addr) bool {
	for _, p := range own {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

// ServerFault says why a DNS or NTP server address given by a WAN peer (a DHCP lease, a PPP
// session's IPCP) can't be used, or "". own are the addresses the box has. Pure (A-1160, A-2014).
func ServerFault(a netip.Addr, own []netip.Prefix) string {
	switch {
	case a.Zone() != "" || a.IsLinkLocalUnicast():
		return "link-local"
	case !UsableUnicast(a):
		return "not a host's address"
	case Holds(own, a):
		return "the box's own address"
	}
	return ""
}

// OverlapWord is in a refusal that says a WAN peer's offer would take over a network the box has.
const OverlapWord = "would take over"
