package nft

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/container/spec"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// ContainerEnd is a container's host end as the kernel has it now: its name, and the addresses the
// container holds, a following address6 resolved against the bridge's prefix today.
type ContainerEnd struct {
	ID   string // the /container row
	Dev  string // ct<n>
	V4   []netip.Addr
	V6   []netip.Addr
	MAC  string
	Zone string
	// Closed is a host end no running row holds any more but that is still in the kernel, for the time the
	// manager takes to stop its container and detach it: it sends nothing.
	Closed bool
}

// ContainerSourceChain names a host end's ingress chain.
func ContainerSourceChain(dev string) string { return "ctsrc_" + dev }

// ContainerSourceCounter counts what it drops.
func ContainerSourceCounter(dev string) string { return "ctsrc_" + dev }

// LinkLocal is the EUI-64 link-local address a MAC gives, which the manager sets inside with
// addr_gen_mode 0, so it's the only link-local the container end has.
func LinkLocal(mac string) (netip.Addr, bool) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return netip.Addr{}, false
	}
	b := [16]byte{0xfe, 0x80}
	b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15] = hw[0]^0x02, hw[1], hw[2], 0xff, 0xfe, hw[3], hw[4], hw[5]
	return netip.AddrFrom16(b), true
}

// ConfigEnds works the host ends out from config alone, for a preview or a box with no container
// running: each enabled container on a network, with its allocated number.
func ConfigEnds(e *schema.Effective) []ContainerEnd { return Ends(e, nil, nil) }

// Ends works out the host ends that exist, with exists saying which do, and a following address6
// resolved against the bridge's IPv6 prefixes as the kernel has them now, so a delegated prefix that
// moved moves the chain's addresses with it. Nil functions take every end, and config's prefixes. The
// result is never nil, so an input given it makes no ends from config.
func Ends(e *schema.Effective, exists func(dev string) bool, prefixes func(bridge string) []netip.Prefix) []ContainerEnd {
	out := []ContainerEnd{}
	for _, r := range e.Config.Rows(ct.Path) {
		// A row that is disabled, or held by the standby role, keeps its checks for as long as its host end
		// is in the kernel: the firewall applies before the containers do, and the container is still
		// running for its stop-timeout. With no exists function (a preview) only a running row has one.
		running := ct.Running(e, r.ID)
		if (!running && exists == nil) || r.Get("network").Str() == "" {
			continue
		}
		n, ok := e.ID(schema.PoolCTVeth, r.ID)
		if !ok {
			continue
		}
		end := ContainerEnd{ID: r.ID, Dev: fmt.Sprintf("ct%d", n), MAC: r.Get("mac-address").Str()}
		if exists != nil && !exists(end.Dev) {
			continue
		}
		if end.MAC == "" {
			end.MAC = spec.StableMAC(r.ID)
		}
		v4, v6 := ct.Addresses(e.Config, r)
		if v4.IsValid() {
			end.V4 = []netip.Addr{v4}
		}
		end.V6 = v6
		_, br, ok := ct.NetworkBridge(e.Config, r)
		if ok {
			end.Zone, _ = fw.ZoneOf(e.Config, br)
		}
		if a6, err := netip.ParseAddr(r.Get("address6").Str()); err == nil && ct.HostPart(a6) && prefixes != nil && ok {
			end.V6 = nil
			for _, p := range prefixes(br) {
				if p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Bits() <= 64 {
					end.V6 = append(end.V6, ct.WithPrefix(a6, netip.PrefixFrom(p.Addr(), 64)))
				}
			}
		}
		out = append(out, end)
	}
	return out
}

// ClosedEnds are the host ends the kernel has, named ct<n> and made as veths, that no end in have is: a
// container whose row was removed and that is still stopping. Each drops everything it sends, whatever the
// rows say, until the manager detaches it. dev says whether a name is such a veth.
func ClosedEnds(have []ContainerEnd, devs []string, isVeth func(dev string) bool) []ContainerEnd {
	known := map[string]bool{}
	for _, h := range have {
		known[h.Dev] = true
	}
	var out []ContainerEnd
	for _, d := range devs {
		if known[d] || !ctDevName.MatchString(d) || (isVeth != nil && !isVeth(d)) {
			continue
		}
		out = append(out, ContainerEnd{ID: "closed-" + d, Dev: d, Closed: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dev < out[j].Dev })
	return out
}

var ctDevName = regexp.MustCompile(`^ct[0-9]{1,5}$`)

// compileContainerSource is container-source (A-404): an ingress chain on each container's host end,
// ahead of the bridge and every pair, accepting only the container's own addresses, its link-local,
// and DAD from ::, and dropping the rest, counted. A container with CAP_NET_RAW or CAP_NET_ADMIN
// can't then send as another container, which rules naming container addresses rely on.
//
// The chain is made only for a host end that exists, as an ingress hook needs its device. The
// containers subsystem keeps a host end down until this chain is in the kernel, so nothing it sends
// is ever unchecked.
func (c *compiler) compileContainerSource() {
	ends := c.in.ContainerEnds
	sort.Slice(ends, func(i, j int) bool { return ends[i].Dev < ends[j].Dev })
	for _, end := range ends {
		ch := c.chain(ContainerSourceChain(end.Dev), fmt.Sprintf("type filter hook ingress device %q priority -500; policy accept;", end.Dev))
		tag := "implicit:container-source:" + end.ID
		ctr := c.counter(ContainerSourceCounter(end.Dev))
		if end.Closed {
			ch.add(ctr+" drop", tag)
			continue
		}
		if len(end.V4) > 0 {
			ch.add("meta nfproto ipv4 ip saddr "+addrSet(end.V4)+" accept", tag)
		}
		ch.add("meta nfproto ipv4 "+ctr+" drop", tag)
		six := slices.Clone(end.V6)
		if ll, ok := LinkLocal(end.MAC); ok {
			six = append(six, ll)
		}
		six = append(six, netip.IPv6Unspecified())
		ch.add("meta nfproto ipv6 ip6 saddr "+addrSet(six)+" accept", tag)
		ch.add("meta nfproto ipv6 "+ctr+" drop", tag)
	}
}

// NeighbourTable is the neighbour half of container-source (M13-1, A-697): an inet ingress hook sees
// IPv4 and IPv6 only, so ARP, and a neighbour advertisement sent from the container's own link-local,
// pass it whatever address they announce, and a container with CAP_NET_RAW could take another's
// traffic through the box's neighbour cache. A table of family netdev, flintwall-ct, has a chain on
// each host end that drops ARP whose sender isn't the container's IPv4 address, neighbour
// advertisements whose target isn't one of its own addresses or its link-local, and any router
// advertisement. First of all, any frame whose Ethernet source isn't the container's own MAC, any in a
// VLAN tag, and any that isn't ARP, IPv4 or IPv6 (A-1650).
// It's the whole table each time, so a host end that's gone loses its chain.
func NeighbourTable(ends []ContainerEnd) string {
	var b strings.Builder
	b.WriteString("add table netdev " + NeighbourTableName + "\ndelete table netdev " + NeighbourTableName + "\n")
	if len(ends) == 0 {
		return b.String()
	}
	b.WriteString("add table netdev " + NeighbourTableName + "\n")
	sorted := slices.Clone(ends)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Dev < sorted[j].Dev })
	for _, e := range sorted {
		ch := fmt.Sprintf("netdev %s %s", NeighbourTableName, e.Dev)
		tag := fmt.Sprintf(" comment %q", "implicit:container-source:"+e.ID)
		fmt.Fprintf(&b, "add chain %s { type filter hook ingress device %q priority -500; policy accept; }\n", ch, e.Dev)
		// The Ethernet source is the container's own MAC, whatever the frame carries (A-1650): a container
		// with CAP_NET_RAW that sent another port's MAC as its source would move that MAC to its own port
		// in the bridge's table and take the port's traffic. An end with no MAC to hold it to drops all.
		if e.Closed {
			fmt.Fprintf(&b, "add rule %s counter drop%s\n", ch, tag)
			continue
		}
		if hw, err := net.ParseMAC(e.MAC); err == nil && len(hw) == 6 {
			fmt.Fprintf(&b, "add rule %s ether saddr != %s counter drop%s\n", ch, hw, tag)
		} else {
			fmt.Fprintf(&b, "add rule %s counter drop%s\n", ch, tag)
		}
		// And a host end carries untagged ARP, IPv4 and IPv6 only (A-1650): a tag, or a frame type nothing
		// here speaks, would cross the bridge past every check above and below, to a VLAN device on the
		// bridge or a port that takes it. A tagged frame is untagged by the kernel before the hook, so
		// the type rule sees its inner type, and the tag is dropped by its own rule.
		fmt.Fprintf(&b, "add rule %s ether type vlan counter drop%s\n", ch, tag)
		fmt.Fprintf(&b, "add rule %s meta protocol != { ip, ip6, arp } counter drop%s\n", ch, tag)
		if len(e.V4) > 0 {
			fmt.Fprintf(&b, "add rule %s meta protocol arp arp saddr ip != %s counter drop%s\n", ch, addrSet(append(slices.Clone(e.V4), netip.IPv4Unspecified())), tag)
		} else {
			fmt.Fprintf(&b, "add rule %s meta protocol arp counter drop%s\n", ch, tag)
		}
		targets := slices.Clone(e.V6)
		if ll, ok := LinkLocal(e.MAC); ok {
			targets = append(targets, ll)
		}
		var hex []string
		for _, a := range targets {
			x := a.As16()
			hex = append(hex, fmt.Sprintf("0x%x", x[:]))
		}
		slices.Sort(hex)
		fmt.Fprintf(&b, "add rule %s meta protocol ip6 icmpv6 type nd-neighbor-advert @th,64,128 != { %s } counter drop%s\n", ch, strings.Join(hex, ", "), tag)
		fmt.Fprintf(&b, "add rule %s meta protocol ip6 icmpv6 type nd-router-advert counter drop%s\n", ch, tag)
	}
	return b.String()
}

// NeighbourTableName is the netdev table's.
const NeighbourTableName = "flintwall-ct"

func addrSet(as []netip.Addr) string {
	s := make([]string, 0, len(as))
	for _, a := range as {
		s = append(s, a.String())
	}
	slices.Sort(s)
	s = slices.Compact(s)
	if len(s) == 1 {
		return s[0]
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// containerProbes is check-probe for a container's tcp health check: from the box to its address
// and health-port, in self -> its zone only, and nothing else.
func (c *compiler) containerProbes(p fw.Pair, ch *Chain) {
	for _, end := range c.containerEnds() {
		if end.Zone != p.To {
			continue
		}
		r, ok := c.c.Row(ct.Path, end.ID)
		if !ok || ct.Get(ct.Path, r, "health-probe").Str() != "tcp" {
			continue
		}
		port := r.Get("health-port").Int()
		if port == 0 {
			continue
		}
		// To address, or to address6 with no address, as the manager probes.
		var a netip.Addr
		switch {
		case len(end.V4) > 0:
			a = end.V4[0]
		case len(end.V6) > 0:
			a = end.V6[0]
		default:
			continue
		}
		fam := "ip"
		if a.Is6() {
			fam = "ip6"
		}
		c.implicit(p, ch, fmt.Sprintf("%s daddr %s tcp dport %d %s accept", fam, a, port, c.ctr(p, "check")), "check-probe:"+end.ID)
	}
}

// containerEnds is what the input says, or config's view when the input has none, as for a preview.
func (c *compiler) containerEnds() []ContainerEnd {
	if c.in.ContainerEnds != nil {
		return c.in.ContainerEnds
	}
	return ConfigEnds(c.e)
}
