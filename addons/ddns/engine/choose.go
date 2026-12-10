package engine

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Source is where one of a record's addresses comes from (A-107's forms, and the audit's web).
type Source struct {
	// Kind is interface (<interface>), pool (<interface>@<pool>), alias (alias:<name>, a
	// dynamic-ipv6-host alias), web (web:<interface>) or literal (an address written out).
	Kind      string
	Interface string
	Pool      string
	Alias     string
	Addr      netip.Addr
}

func (s Source) String() string {
	switch s.Kind {
	case "pool":
		return s.Interface + "@" + s.Pool
	case "alias":
		return "alias:" + s.Alias
	case "web":
		return "web:" + s.Interface
	case "literal":
		return s.Addr.String()
	}
	return s.Interface
}

// ParseSource reads one source as the record's ipv4-from and ipv6-from fields hold it.
func ParseSource(v string, ipv6 bool) (Source, error) {
	fam := "IPv4"
	if ipv6 {
		fam = "IPv6"
	}
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Is6() != ipv6 || a.Is4In6() || a.Zone() != "" {
			return Source{}, fmt.Errorf("%s isn't an %s address", v, fam)
		}
		return Source{Kind: "literal", Addr: a}, nil
	}
	ok := func(n string) bool {
		if n == "" || len(n) > 64 {
			return false
		}
		for _, r := range n {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return false
			}
		}
		return true
	}
	switch {
	case strings.HasPrefix(v, "alias:"):
		if !ipv6 {
			return Source{}, fmt.Errorf("%s: a dynamic-ipv6-host alias is an IPv6 source", v)
		}
		if n := strings.TrimPrefix(v, "alias:"); ok(n) {
			return Source{Kind: "alias", Alias: n}, nil
		}
	case strings.HasPrefix(v, "web:"):
		if n := strings.TrimPrefix(v, "web:"); ok(n) {
			return Source{Kind: "web", Interface: n}, nil
		}
	case strings.Contains(v, "@"):
		if !ipv6 {
			return Source{}, fmt.Errorf("%s: <interface>@<pool> is an IPv6 source", v)
		}
		i, p, _ := strings.Cut(v, "@")
		if ok(i) && ok(p) {
			return Source{Kind: "pool", Interface: i, Pool: p}, nil
		}
	default:
		if ok(v) {
			return Source{Kind: "interface", Interface: v}, nil
		}
	}
	return Source{}, fmt.Errorf("%q isn't a source: <interface>, <interface>@<pool>, alias:<name>, web:<interface> or an address", v)
}

// KernelAddr is one address the kernel has on an interface, with its flags, from /ip/address's
// kernel view.
type KernelAddr struct {
	Prefix     netip.Prefix
	Interface  string
	Secondary  bool
	Temporary  bool
	Deprecated bool
	Tentative  bool
	DadFailed  bool
}

var ula = netip.MustParsePrefix("fc00::/7")

// usable says whether an address may be published (the audit's "Which IPv6 address"): never a
// temporary, deprecated, tentative, failed, link-local or ULA address (ULA only with includeULA),
// and never loopback, multicast or unspecified. IPv4 link-local is left out too.
func usable(a KernelAddr, includeULA bool) bool {
	ad := a.Prefix.Addr()
	if a.Tentative || a.DadFailed || a.Deprecated || a.Temporary || !ad.IsValid() {
		return false
	}
	if ad.IsLinkLocalUnicast() || ad.IsLoopback() || ad.IsMulticast() || ad.IsUnspecified() {
		return false
	}
	if ad.Is6() && ula.Contains(ad) && !includeULA {
		return false
	}
	return true
}

// Choose picks the one address a source gives from an interface's kernel addresses, of one
// family, inside within when it's valid (a pool's prefix). On IPv4 the primary address; on IPv6
// the oldest usable one, by when it was first seen, so a new stable address after a prefix
// change doesn't replace one still valid, and a temporary one never wins. firstSeen is kept by
// the caller and updated here.
func Choose(addrs []KernelAddr, ipv6, includeULA bool, within netip.Prefix, firstSeen map[string]time.Time, now time.Time) (netip.Addr, bool) {
	var cands []KernelAddr
	for _, a := range addrs {
		ad := a.Prefix.Addr()
		if ad.Is6() != ipv6 || ad.Is4In6() || !usable(a, includeULA) {
			continue
		}
		if within.IsValid() && !within.Contains(ad) {
			continue
		}
		cands = append(cands, a)
	}
	if len(cands) == 0 {
		return netip.Addr{}, false
	}
	if firstSeen != nil {
		for _, a := range cands {
			if _, ok := firstSeen[a.Prefix.Addr().String()]; !ok {
				firstSeen[a.Prefix.Addr().String()] = now
			}
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.Secondary != b.Secondary {
			return !a.Secondary
		}
		if ipv6 && firstSeen != nil {
			ta, tb := firstSeen[a.Prefix.Addr().String()], firstSeen[b.Prefix.Addr().String()]
			if !ta.Equal(tb) {
				return ta.Before(tb)
			}
		}
		return a.Prefix.Addr().Less(b.Prefix.Addr())
	})
	return cands[0].Prefix.Addr(), true
}

// HostIn puts a host part, such as ::10, in a prefix, as a dynamic-ipv6-host alias does.
func HostIn(p netip.Prefix, host netip.Addr) netip.Addr {
	pb, hb := p.Masked().Addr().As16(), host.As16()
	bits := p.Bits()
	for i := 0; i < 16; i++ {
		keep := 0
		switch {
		case bits >= 8*(i+1):
			keep = 0xff
		case bits > 8*i:
			keep = 0xff << (8 - (bits - 8*i)) & 0xff
		}
		pb[i] = pb[i]&byte(keep) | hb[i]&^byte(keep)
	}
	return netip.AddrFrom16(pb)
}

// Private says whether an IPv4 address can't be reached from the internet: RFC 1918, shared
// address space and the like, the sign of a WAN behind another NAT, where web: is the source to use.
// Public says an address could be one the Internet reaches: not loopback, link-local, multicast,
// unspecified, private (IPv4 private and shared, IPv6 unique-local). A web source's answer must be
// one, as it is published for the hostname.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsPrivate() {
		return false
	}
	return !Private(a)
}

func Private(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return true
		}
	}
	return false
}
