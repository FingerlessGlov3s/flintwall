package liveaddr

import "net/netip"

// KernelAddr is one address on an interface as the kernel has it (A-3733). The firewall's dynamic
// IPv6 host alias and an AAAA record's address-alias read an interface's addresses as these, through
// AliasAddresses, so a SLAAC address is answered by both.
type KernelAddr struct {
	Addr       netip.Addr
	Bits       int
	Deprecated bool
	Global     bool
}

// FromPrefix is the address a configured prefix stands for, as the kernel would classify it.
func FromPrefix(p netip.Prefix) KernelAddr {
	return KernelAddr{Addr: p.Addr(), Bits: p.Bits(), Global: p.Addr().IsGlobalUnicast() && !p.Addr().IsLinkLocalUnicast()}
}

// AliasPrefixes are the prefixes of the addresses a dynamic IPv6 host alias puts its host parts on:
// IPv6 global addresses, a unique local one only with ula, a deprecated one only with deprecated.
// Sorted by address, no repeats.
func AliasPrefixes(addrs []KernelAddr, ula, deprecated bool) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range addrs {
		if !x.Addr.Is6() || x.Addr.Is4In6() || x.Addr.IsLinkLocalUnicast() || !x.Global {
			continue
		}
		if x.Addr.IsPrivate() && !ula {
			continue
		}
		if x.Deprecated && !deprecated {
			continue
		}
		p := netip.PrefixFrom(x.Addr, x.Bits).Masked()
		if !contains(out, p) {
			out = append(out, p)
		}
	}
	sortPrefixes(out)
	return out
}

func contains(l []netip.Prefix, p netip.Prefix) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

func sortPrefixes(l []netip.Prefix) {
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && l[j].Addr().Compare(l[j-1].Addr()) < 0; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
}

// AliasAddresses are the addresses a dynamic IPv6 host alias holds: each host part on each prefix of
// addrs that AliasPrefixes keeps. Sorted, no repeats. This is the one place the two readers combine.
func AliasAddresses(hosts []netip.Addr, addrs []KernelAddr, ula, deprecated bool) []netip.Addr {
	var out []netip.Addr
	for _, p := range AliasPrefixes(addrs, ula, deprecated) {
		for _, h := range hosts {
			if x, ok := CombineHost(p, h); ok && !containsAddr(out, x) {
				out = append(out, x)
			}
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Compare(out[j-1]) < 0; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func containsAddr(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}

// CombineHost puts a host part on a prefix. A host part with bits in the prefix doesn't fit.
func CombineHost(p netip.Prefix, h netip.Addr) (netip.Addr, bool) {
	pb, hb := p.Masked().Addr().As16(), h.As16()
	for i := range pb {
		bit := i * 8
		switch {
		case bit+8 <= p.Bits():
			if hb[i] != 0 {
				return netip.Addr{}, false
			}
		case bit < p.Bits():
			keep := byte(0xff) << (8 - (p.Bits() - bit))
			if hb[i]&keep != 0 {
				return netip.Addr{}, false
			}
			pb[i] |= hb[i]
		default:
			pb[i] = hb[i]
		}
	}
	return netip.AddrFrom16(pb), true
}
