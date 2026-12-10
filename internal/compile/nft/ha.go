package nft

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// GateSet is the takeover gate's flag set. The HA subsystem adds ipv4 and ipv6 to it to open the
// gate and flushes it to close it. It's the packet path's (Dyn), so a reload never fills it, and
// a fresh one is empty: closed, which is fail closed on a standby. The HA subsystem asserts it
// again every second, so an active box's gate opens again within a second of a full reload.
const GateSet = "ha_gate_open"

// GateCounter counts what the closed gate drops.
const GateCounter = "ha-takeover-gate"

// VMACSpeakSet is the virtual-MAC macvlans this box may send from: those of the instances keepalived
// says this box is master of. The HA subsystem sets it at each state change and again every few
// seconds. It's the packet path's (Dyn), so a reload empties it: nothing speaks until the subsystem
// says so again, which is fail closed (A-3096).
const VMACSpeakSet = "ha_vmac_speak"

// VMACQuietCounter counts what a quiet macvlan was kept from sending.
const VMACQuietCounter = "ha-vmac-quiet"

// ARPFamily and ARPTableName are the arp table that holds the quiet row for ARP (A-3110). ARP leaves by
// the arp family's output hook, which no inet chain sees, so a standby's kernel could still send ARP
// from a virtual MAC (a neighbour probe of an entry made while it was active, or a reply) and move the
// switches' entry for it. An nft set belongs to one table and a rule can name only its own table's, so
// the arp table has a speak set of its own, with the inet one's name, and the HA subsystem fills both
// in one transaction (VMACSpeakScript).
const (
	ARPFamily    = "arp"
	ARPTableName = "flintwall"
	ARPTableRef  = ARPFamily + " " + ARPTableName
	// ARPChainName is the arp table's one chain, on the output hook.
	ARPChainName = "output"
	// VMACQuietARPCounter counts the ARP a quiet macvlan was kept from sending.
	VMACQuietARPCounter = "ha-vmac-quiet-arp"
	// VMACQuietTag is the quiet rows' comment, the inet one's and the arp one's.
	VMACQuietTag = "implicit:ha-vmac-quiet"
)

// ARPQuiet is the arp table's quiet row: the virtual-MAC macvlans, quoted and sorted.
type ARPQuiet struct {
	Macvlans []string
}

// ARPDecl makes the arp table and its speak set, empty when new and left as it is when there: "" with
// no virtual MAC. An apply sends it with the inet table's new sets, so the HA subsystem's write of both
// speak sets finds both.
func (o *Output) ARPDecl() string {
	if o.ARP == nil {
		return ""
	}
	return fmt.Sprintf("add table %s\nadd set %s %s { type ifname; }\n", ARPTableRef, ARPTableRef, VMACSpeakSet)
}

// ARPRules is the rest of the arp table: the counter, the chain, and its one row, replaced.
func (o *Output) ARPRules() string {
	if o.ARP == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add counter %s %s\n", ARPTableRef, VMACQuietARPCounter)
	fmt.Fprintf(&b, "add chain %s %s { type filter hook output priority filter; policy accept; }\n", ARPTableRef, ARPChainName)
	fmt.Fprintf(&b, "flush chain %s %s\n", ARPTableRef, ARPChainName)
	fmt.Fprintf(&b, "add rule %s %s oifname { %s } oifname != @%s counter name %q drop comment %q\n", ARPTableRef, ARPChainName,
		strings.Join(o.ARP.Macvlans, ", "), VMACSpeakSet, VMACQuietARPCounter, VMACQuietTag)
	return b.String()
}

// ARPText is the whole arp table, "" with no virtual MAC.
func (o *Output) ARPText() string { return o.ARPDecl() + o.ARPRules() }

// ARPRemove takes the arp table away, whether or not it is there.
const ARPRemove = "add table " + ARPTableRef + "\ndelete table " + ARPTableRef + "\n"

// VMACSpeakScript replaces both speak sets' members, the inet table's and the arp table's, in one nft
// transaction: a macvlan that stays speaking is never quiet in between, and the two rows never
// disagree. If either set is missing nothing changes, and the HA subsystem tries again (A-3096, A-3110).
func VMACSpeakScript(macvlans []string) string {
	cmd := fmt.Sprintf("flush set %s %s %s; flush set %s %s", Family, Table, VMACSpeakSet, ARPTableRef, VMACSpeakSet)
	if len(macvlans) > 0 {
		q := make([]string, len(macvlans))
		for i, m := range macvlans {
			q[i] = strconv.Quote(m)
		}
		el := strings.Join(q, ", ")
		cmd += fmt.Sprintf("; add element %s %s %s { %s }; add element %s %s { %s }", Family, Table, VMACSpeakSet, el, ARPTableRef, VMACSpeakSet, el)
	}
	return cmd
}

// haOn reports HA enabled, and returns its rows with defaults.
func (c *compiler) haOn() (g, sync schema.EffRow, vrrp []schema.EffRow, ok bool) {
	if c.e.Registry == nil || c.e.Registry.Object(schemaha.Path) == nil {
		return g, sync, nil, false
	}
	g = c.e.Rows(schemaha.Path)[0]
	// raw-disabled: the singleton's own setting, which no trigger holds
	if g.Get("disabled").Bool() {
		return g, sync, nil, false
	}
	sync = c.e.Rows(schemaha.SyncPath)[0]
	for _, r := range c.e.Rows(schemaha.VRRPPath) {
		if r.Enabled() {
			vrrp = append(vrrp, r)
		}
	}
	return g, sync, vrrp, true
}

// addVMACs puts each virtual-MAC macvlan in the zones its parent interface is in. The adverts
// leave and arrive by the macvlan, and so does everything sent to the virtual MAC, so a macvlan in
// no zone would meet the unzoned drop and both boxes would go active (A-3060).
func (c *compiler) addVMACs() {
	c.vmacs = schemaha.VMACs(c.e)
	parents := make([]string, 0, len(c.vmacs))
	for p := range c.vmacs {
		parents = append(parents, p)
	}
	sort.Strings(parents)
	for _, parent := range parents {
		for _, z := range c.zones {
			if !slices.Contains(c.zoneIfs[z], parent) {
				continue
			}
			for _, m := range c.vmacs[parent] {
				if !slices.Contains(c.zoneIfs[z], m) {
					c.zoneIfs[z] = append(c.zoneIfs[z], m)
				}
			}
		}
	}
}

// ifGroup is an interface's name and the macvlans that stand for it (A-3173), the name first.
func (c *compiler) ifGroup(name string) []string {
	return append([]string{name}, c.vmacs[name]...)
}

// ifMatch is an interface match, iifname or oifname, of a name as every row writes it: the name and
// its virtual-MAC macvlans, so traffic the hosts address to the virtual MAC is matched as the parent's
// (A-3173). A drop by the parent drops it, and a negation leaves the whole group out, which fails
// closed. A name with no macvlan is written as before.
func (c *compiler) ifMatch(field, name string, neg bool) string {
	g := c.ifGroup(name)
	if len(g) == 1 {
		return ifMatchText(field, name, neg)
	}
	q := make([]string, len(g))
	for i, n := range g {
		q[i] = strconv.Quote(n)
	}
	op := " "
	if neg {
		op = " != "
	}
	return field + op + "{ " + strings.Join(q, ", ") + " }"
}

// compileVMACQuiet is the row that keeps a box that isn't master of an instance from sending from the
// instance's virtual MAC. Both boxes have the macvlan, with the same MAC; a frame from the standby's,
// a neighbour probe left over from its time as active or a multicast report as it lets an address go,
// moves the switches' entry for the MAC to the standby's port, and the hosts' traffic to the gateway
// goes there until the active next sends from it (lab, A-3096). It is first in output. VRRP is left
// alone: only a master sends adverts, and a new master's first ones must not wait for the set.
// keepalived's own announcements leave by a packet socket, outside these hooks.
func (c *compiler) compileVMACQuiet(output *Chain) {
	var macvlans []string
	for _, ms := range c.vmacs {
		for _, m := range ms {
			if !slices.Contains(macvlans, strconv.Quote(m)) {
				macvlans = append(macvlans, strconv.Quote(m))
			}
		}
	}
	if len(macvlans) == 0 {
		return
	}
	sort.Strings(macvlans)
	c.addSet(&Set{Name: VMACSpeakSet, Type: "ifname", Dyn: true})
	output.add(fmt.Sprintf("oifname { %s } oifname != @%s meta l4proto != 112 %s drop", strings.Join(macvlans, ", "), VMACSpeakSet, c.counter(VMACQuietCounter)), VMACQuietTag)
	// ARP is outside the inet hooks: the same row, in the arp table (A-3110).
	c.out.ARP = &ARPQuiet{Macvlans: macvlans}
}

// compileGate is the takeover-gate row, first in forward after the stale-prefix row: new forwarded
// connections are dropped while the gate's set doesn't hold the packet's family.
func (c *compiler) compileGate(forward *Chain) {
	g, _, _, ok := c.haOn()
	if !ok || !g.Get("takeover-gate").Bool() {
		return
	}
	c.addSet(&Set{Name: GateSet, Type: "nf_proto", Dyn: true})
	forward.add(fmt.Sprintf("ct state new meta nfproto != @%s %s drop", GateSet, c.counter(GateCounter)), "implicit:takeover-gate")
}

// compileSyncRows are ha-state-sync and ha-config-sync, the sync link's rows. The sync interface
// is in the built-in zone ha-sync, which has no forward pairs: it isn't in any zone's set, so
// forward's unzoned drop takes anything routed through it, and these rows, ahead of input's and
// output's dispatch, are all it may carry, to and from peer-address only.
func (c *compiler) compileSyncRows(input, output *Chain) {
	_, sync, _, ok := c.haOn()
	if !ok {
		return
	}
	iface := sync.Get("interface").Str()
	peer, err := netip.ParseAddr(sync.Get("peer-address").Str())
	if iface == "" || err != nil {
		return
	}
	ipw := "ip"
	if peer.Is6() {
		ipw = "ip6"
	}
	in := fmt.Sprintf("iifname %q", iface)
	out := fmt.Sprintf("oifname %q", iface)
	from := fmt.Sprintf("%s saddr %s", ipw, peer)
	to := fmt.Sprintf("%s daddr %s", ipw, peer)
	if peer.Is6() {
		// Neighbour discovery on the link, which no zone's nd row covers.
		nd := "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255"
		input.add(in+" "+nd+" "+c.counter("ha-sync")+" accept", "implicit:ha-sync-nd")
		output.add(out+" "+nd+" "+c.counter("ha-sync")+" accept", "implicit:ha-sync-nd")
	}
	if sync.Get("conntrack-sync").Bool() {
		port := sync.Get("port").Int()
		proto := "udp"
		if sync.Get("transport").Str() == "tcp" {
			proto = "tcp"
		}
		switch sync.Get("transport").Str() {
		case "multicast":
			group := sync.Get("multicast-group").Str()
			input.add(fmt.Sprintf("%s %s udp dport %d %s accept", in, from, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
			output.add(fmt.Sprintf("%s %s daddr %s udp dport %d %s accept", out, ipw, group, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
		case "tcp":
			// Either box may connect: the port both ways, and the replies.
			input.add(fmt.Sprintf("%s %s tcp dport %d %s accept", in, from, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
			input.add(fmt.Sprintf("%s %s tcp sport %d ct state established %s accept", in, from, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
			output.add(fmt.Sprintf("%s %s tcp dport %d %s accept", out, to, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
			output.add(fmt.Sprintf("%s %s tcp sport %d ct state established %s accept", out, to, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
		default:
			input.add(fmt.Sprintf("%s %s %s dport %d %s accept", in, from, proto, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
			output.add(fmt.Sprintf("%s %s %s dport %d %s accept", out, to, proto, port, c.counter("ha-state-sync")), "implicit:ha-state-sync")
		}
	}
	// The pair's channel runs whatever config-sync says: heartbeats, the peer's role and checks, the
	// runtime stream and the checks at connect. config-sync=no stops config being copied, not the
	// channel (A-812).
	{
		port := sync.Get("config-port").Int()
		input.add(fmt.Sprintf("%s %s tcp dport %d %s accept", in, from, port, c.counter("ha-config-sync")), "implicit:ha-config-sync")
		input.add(fmt.Sprintf("%s %s tcp sport %d ct state established %s accept", in, from, port, c.counter("ha-config-sync")), "implicit:ha-config-sync")
		output.add(fmt.Sprintf("%s %s tcp dport %d %s accept", out, to, port, c.counter("ha-config-sync")), "implicit:ha-config-sync")
		output.add(fmt.Sprintf("%s %s tcp sport %d ct state established %s accept", out, to, port, c.counter("ha-config-sync")), "implicit:ha-config-sync")
	}
}

// vrrpRows are the vrrp rows of a pair to or from self, on the zone's interfaces an instance runs
// on: protocol 112 with TTL or hop limit 255 (RFC 9568 5.1.1.3), from the peer. The peer is its
// unicast-peer, or its own addresses as its heartbeat says: on IPv4 those in the interface's
// subnets, on IPv6 its link-local addresses, which adverts come from. Until the peer has been
// heard, IPv4 takes the interface's subnets and IPv6 fe80::/10, so a pair can find each other.
func (c *compiler) vrrpRows(p fw.Pair, ch *Chain) {
	_, _, vrrp, ok := c.haOn()
	if !ok || len(vrrp) == 0 {
		return
	}
	zone := p.From
	in := p.To == "self"
	if !in {
		zone = p.To
	}
	mine := map[string]bool{}
	for _, n := range c.zoneIfs[zone] {
		mine[n] = true
	}
	type side struct {
		srcs map[string]bool
		dsts map[string]bool
	}
	by := map[string]map[int]*side{} // interface -> family
	var ifs []string
	var peer4, peer6 []string
	if c.in.HAPeer != nil {
		peer4, peer6 = c.in.HAPeer()
	}
	for _, r := range vrrp {
		// The adverts use the instance's macvlan with a virtual MAC, which is in its parent's zones.
		iface := schemaha.AdvertInterface(r)
		if !mine[iface] {
			continue
		}
		fam := schemaha.Family(r)
		if by[iface] == nil {
			by[iface] = map[int]*side{}
			ifs = append(ifs, iface)
		}
		s := by[iface][fam]
		if s == nil {
			s = &side{srcs: map[string]bool{}, dsts: map[string]bool{}}
			by[iface][fam] = s
		}
		peers := r.Get("unicast-peer").Items()
		for _, it := range peers {
			s.srcs[it.Str()] = true
			s.dsts[it.Str()] = true
		}
		if len(peers) == 0 {
			if fam == 4 {
				subnets := c.ifSubnets(r.Get("interface").Str(), 4)
				var from []string
				for _, a := range peer4 {
					if ad, err := netip.ParseAddr(a); err == nil && ad.Is4() && inAny(ad, subnets) {
						from = append(from, ad.String())
					}
				}
				if len(from) == 0 {
					from = subnets
				}
				for _, f := range from {
					s.srcs[f] = true
				}
				s.dsts["224.0.0.18"] = true
			} else {
				var from []string
				for _, a := range peer6 {
					if ad, err := netip.ParseAddr(a); err == nil && ad.Is6() && ad.IsLinkLocalUnicast() {
						from = append(from, ad.WithZone("").String())
					}
				}
				if len(from) == 0 {
					from = []string{"fe80::/10"}
				}
				for _, f := range from {
					s.srcs[f] = true
				}
				s.dsts["ff02::12"] = true
			}
		}
	}
	sort.Strings(ifs)
	for _, iface := range ifs {
		for _, fam := range []int{4, 6} {
			s := by[iface][fam]
			if s == nil {
				continue
			}
			ipw, ttl := "ip", "ip ttl 255"
			if fam == 6 {
				ipw, ttl = "ip6", "ip6 hoplimit 255"
			}
			var line string
			if in {
				if len(s.srcs) == 0 {
					continue
				}
				line = fmt.Sprintf("iifname %q meta l4proto 112 %s saddr { %s } %s", iface, ipw, joinSorted(s.srcs), ttl)
			} else {
				line = fmt.Sprintf("oifname %q meta l4proto 112 %s daddr { %s }", iface, ipw, joinSorted(s.dsts))
			}
			c.implicit(p, ch, line+" "+c.ctr(p, "vrrp")+" accept", "vrrp")
		}
	}
}

// inAny says an address is in one of the prefixes.
func inAny(a netip.Addr, prefixes []string) bool {
	for _, p := range prefixes {
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Contains(a) {
			return true
		}
	}
	return false
}

func joinSorted(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(mergeOverlapping(out), ", ")
}

// ifSubnets are an interface's configured subnets of a family.
func (c *compiler) ifSubnets(iface string, fam int) []string {
	var out []string
	for _, r := range ipfam.Addresses(c.c) {
		if c.off(ipfam.AddressPathFor(r.Get("address").Str()), r) || r.Get("interface").Str() != iface {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || p.Addr().Is4() != (fam == 4) || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		out = append(out, p.Masked().String())
	}
	sort.Strings(out)
	return out
}
