package dhcp

import (
	"fmt"
	"net/netip"

	"flintwall.org/flintwall/internal/wan"
)

// The policy limits on what a lease may install (A-1160). A server on the WAN segment is not
// trusted with the box's own addresses or with an unbounded list.
const (
	// MaxClasslessRoutes is the most option 121 routes taken. The option holds at most 255 bytes,
	// which is 28 host routes, so 32 is every route a conforming server can send.
	MaxClasslessRoutes = 32
	// MaxPeerServers is the most DNS servers, and the most NTP sources, taken from one lease.
	MaxPeerServers = 8
	// defaultClassBits: a route shorter than this is treated as a default route, since it sends
	// most of the address space the same way, and is taken only where add-default-route allows.
	defaultClassBits = 8
)

// specialV4 are the destinations no server may route: this network, loopback, link-local, and
// multicast with the reserved block and broadcast above it.
var specialV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// usableUnicast and holds are the WAN peer checks shared with the PPP clients (A-2014).
func usableUnicast(a netip.Addr) bool { return wan.UsableUnicast(a) }

func holds(own []netip.Prefix, a netip.Addr) bool { return wan.Holds(own, a) }

// routeFault says why a classless route can't be installed, or "". The lease's address is among
// own. Pure.
func routeFault(rt Route, lease netip.Prefix, routers []netip.Addr, own []netip.Prefix, allowDefault bool) string {
	d := rt.Dst
	for _, s := range specialV4 {
		if d.Bits() >= s.Bits() && s.Contains(d.Addr()) {
			return "a destination in " + s.String()
		}
	}
	if d.Bits() < defaultClassBits {
		if !allowDefault {
			return "a default route, and add-default-route is no"
		}
	} else {
		for _, o := range own {
			if o.Masked().Overlaps(d) && d.Bits() >= o.Bits() {
				return "it " + OverlapWord + " " + o.Masked().String() + ", which the box has"
			}
		}
	}
	if !usableUnicast(rt.Via) {
		return "the next hop " + rt.Via.String() + " is not a host's address"
	}
	if holds(own, rt.Via) {
		return "the next hop " + rt.Via.String() + " is the box's own address"
	}
	onLink := lease.Masked().Contains(rt.Via)
	for _, r := range routers {
		onLink = onLink || r == rt.Via
	}
	if !onLink {
		return "the next hop " + rt.Via.String() + " is not on the lease's link"
	}
	return ""
}

// OverlapWord (A-1160) is in every refusal that says a server's address or route would take over a network the
// box has, so the clients' alarm can find them in the refused lists.
const OverlapWord = wan.OverlapWord

// LeaseAddressFault says why a DHCPv4 lease's own subnet cannot be installed as sent, or "". The subnet
// the kernel makes connected must not be equal to or inside a prefix the box has, must not hold the
// box's own address, and is not shorter than /8 unless add-default-route allows (A-1160, and the same
// rules as an option 121 route). own are the box's prefixes apart from this lease. Pure.
func LeaseAddressFault(lease netip.Prefix, mode string, own []netip.Prefix) string {
	sub := lease.Masked()
	if holds(own, lease.Addr()) {
		return "it is the box's own address"
	}
	if sub.Bits() < defaultClassBits && mode == "no" {
		return "its subnet is shorter than /8, a default route in effect, and add-default-route is no"
	}
	for _, o := range own {
		if o.Addr().Is4() && o.Masked().Overlaps(sub) && sub.Bits() >= o.Bits() {
			return "its subnet " + OverlapWord + " " + o.Masked().String() + ", which the box has"
		}
	}
	return ""
}

// Accepted4 is the routes of a lease the policy takes, and what was left out with why. Pure.
func Accepted4(l *Lease4, mode string, own []netip.Prefix) ([]Route, []string) {
	refused := append([]string(nil), l.Dropped...)
	own = append(append([]netip.Prefix(nil), own...), l.Address)
	var ok []Route
	for _, c := range l.Classless {
		if why := routeFault(c, l.Address, l.Routers, own, mode != "no"); why != "" {
			refused = append(refused, fmt.Sprintf("option 121 route %s via %s: %s", c.Dst, c.Via, why))
			continue
		}
		ok = append(ok, c)
	}
	return ok, refused
}

// acceptedRouters are the option 3 routers fit to be a next hop.
func acceptedRouters(l *Lease4, own []netip.Prefix) ([]netip.Addr, []string) {
	own = append(append([]netip.Prefix(nil), own...), l.Address)
	var ok []netip.Addr
	var refused []string
	for _, r := range l.Routers {
		switch {
		case !usableUnicast(r):
			refused = append(refused, "router "+r.String()+": not a host's address")
		case holds(own, r):
			refused = append(refused, "router "+r.String()+": the box's own address")
		default:
			ok = append(ok, r)
		}
	}
	return ok, refused
}

// serverFault says why a DNS or NTP server address can't be used, or "".
func serverFault(a netip.Addr, own []netip.Prefix) string { return wan.ServerFault(a, own) }

// capped cuts a list at MaxPeerServers and says how many went.
func capped(what string, n int, refused []string) []string {
	if n > MaxPeerServers {
		refused = append(refused, fmt.Sprintf("%s: more than %d, the last %d ignored", what, MaxPeerServers, n-MaxPeerServers))
	}
	return refused
}

// The limits on a delegation when a client's row names none (the settings' defaults).
const (
	DefaultDelegationMin = 48
	DefaultDelegationMax = 64
)

// nonDelegable are the IPv6 blocks no server may delegate: the unspecified address and the rest of
// ::/8 (loopback, IPv4-compatible, IPv4-mapped), link-local, and multicast.
var nonDelegable = []netip.Prefix{
	netip.MustParsePrefix("::/8"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// delegationFault says why a delegated prefix can't be used, or "". lan is every prefix the box has
// by config, by a static route, or as an address or lease of another client; peers are the other
// clients' current delegations, which are weighed by length: of two that overlap the longer
// is kept and the shorter refused, so one WAN's wide block cannot take the other WAN's real one; two
// equal ones keep the earlier. Pure (A-2012).
func delegationFault(p netip.Prefix, minLen, maxLen int, lan []netip.Prefix, peers Peers) string {
	a := p.Addr()
	switch {
	case !p.IsValid() || !a.Is6() || a.Is4In6() || a.Zone() != "":
		return "not an IPv6 prefix"
	case p.Bits() < minLen || p.Bits() > maxLen:
		return fmt.Sprintf("its length /%d is outside /%d to /%d", p.Bits(), minLen, maxLen)
	}
	for _, n := range nonDelegable {
		if n.Contains(a) {
			return "a block no server may delegate (" + n.String() + ")"
		}
	}
	for _, o := range lan {
		if o.Addr().Is6() && o.Masked().Overlaps(p) {
			return "it overlaps " + o.Masked().String() + ", which the box has"
		}
	}
	for _, o := range peers.Prefixes {
		if !o.Addr().Is6() || !o.Masked().Overlaps(p) {
			continue
		}
		if p.Bits() < o.Bits() || (p.Bits() == o.Bits() && !peers.Held) {
			return "it overlaps " + o.Masked().String() + ", a longer or earlier delegation to another client"
		}
	}
	return kernelFault(p, peers)
}

// KernelPrefix is a prefix the kernel holds, from any source: an address, a connected route, a router
// advertisement, PPP, a routing protocol, a static route, another WAN. Unreach is a route that reaches
// nothing (unreachable, blackhole or prohibit), as an aggregate guard is (A-2440).
type KernelPrefix struct {
	Prefix  netip.Prefix
	Iface   string
	Origin  string
	Table   uint32
	Unreach bool
}

// kernelFault says why the kernel's prefixes refuse a delegation, or "". A prefix inside what this
// client held before, or inside another client's delegation, is not a second network: the first is the
// box's own routing of the same delegation, and the second is weighed by length above. A route that
// reaches nothing and is wider than the delegation is an aggregate guard, not a network the box reaches
// another way. Pure.
func kernelFault(p netip.Prefix, peers Peers) string {
	if peers.KernelErr != nil {
		return "the prefixes the kernel holds could not be read (" + peers.KernelErr.Error() + "), so the delegation was not taken"
	}
	inside := func(k netip.Prefix, in []netip.Prefix) bool {
		for _, o := range in {
			if o.Addr().Is6() && o.Bits() <= k.Bits() && o.Masked().Contains(k.Addr()) {
				return true
			}
		}
		return false
	}
	for _, k := range peers.Kernel {
		kp := k.Prefix
		if !kp.IsValid() || !kp.Addr().Is6() || kp.Bits() == 0 || !kp.Masked().Overlaps(p) {
			continue
		}
		if inside(kp, peers.Mine) || inside(kp, peers.Prefixes) || (k.Unreach && kp.Bits() < p.Bits()) {
			continue
		}
		where := ""
		if k.Iface != "" {
			where = " on " + k.Iface
		}
		return "it overlaps " + kp.Masked().String() + ", which the kernel holds" + where + " (" + k.Origin + ")"
	}
	return ""
}

// Accepted6 is the part of a DHCPv6 lease the policy takes: a copy without the delegated prefix or
// the IA_NA address that fail it, and what was left out with why. own are the addresses the box has
// (the delegation may not hold them as the IA_NA address may not be one of them). Pure.
func Accepted6(l *Lease6, minLen, maxLen int, lan, own []netip.Prefix) (*Lease6, []string) {
	return Accepted6Among(l, minLen, maxLen, lan, own, Peers{})
}

// Peers are the other clients' current delegations, and whether the lease checked is one already held
// (an equal block then stays).
type Peers struct {
	Prefixes []netip.Prefix
	Held     bool
	// Kernel is what the kernel holds, and Mine the delegations this client held (current or still
	// deprecating), whose routes the box put there itself. KernelErr is a failed read of the kernel:
	// the delegation is then refused, not taken unchecked.
	Kernel    []KernelPrefix
	Mine      []netip.Prefix
	KernelErr error
}

// Accepted6Among is Accepted6 with the other clients' delegations weighed by length.
func Accepted6Among(l *Lease6, minLen, maxLen int, lan, own []netip.Prefix, peers Peers) (*Lease6, []string) {
	out := *l
	var refused []string
	if l.Prefix.IsValid() {
		if why := delegationFault(l.Prefix, minLen, maxLen, lan, peers); why != "" {
			refused = append(refused, fmt.Sprintf("delegated prefix %s: %s", l.Prefix, why))
			out.Prefix, out.PL, out.VL = netip.Prefix{}, 0, 0
		}
	}
	if l.Addr.IsValid() {
		why := ""
		switch {
		case !usableUnicast(l.Addr):
			why = "not a host's address"
		case holds(own, l.Addr):
			why = "the box's own address"
		}
		if why != "" {
			refused = append(refused, fmt.Sprintf("address %s: %s", l.Addr, why))
			out.Addr, out.AddrPL, out.AddrVL = netip.Addr{}, 0, 0
		}
	}
	return &out, refused
}
