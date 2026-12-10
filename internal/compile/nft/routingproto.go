package nft

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// routingProtocols are the implicit rows A-357 gives BGP, BFD and OSPF: visible, following the
// config, as a tunnel's listener does. BGP: TCP to the local port from each enabled peer's
// address, in any zone, with TTL or hop limit 255 when ttl-security is on. BFD: UDP 3784 with TTL
// 255 from a single-hop session's neighbour, or 4784 from a multihop one, only while a client asks
// for it. OSPF: protocol 89 to the groups and the box's own addresses, from the link, on interfaces
// that aren't passive.
func (c *compiler) routingProtocols(p fw.Pair, ch *Chain) {
	if c.e.Registry.Object(routing.BGPPeerPath) == nil {
		return
	}
	var rows []string
	add := func(s string) {
		for _, r := range rows {
			if r == s {
				return
			}
		}
		rows = append(rows, s)
	}
	reg, cfg := c.e.Registry, c.c
	for _, peer := range cfg.Rows(routing.BGPPeerPath) {
		if c.off(routing.BGPPeerPath, peer) {
			continue
		}
		// A disabled template disables its peers, and a disabled instance its own: BIRD refuses
		// them, so the port isn't opened for them.
		if routing.PeerTemplateDisabled(cfg, peer) {
			continue
		}
		// The instance is the peer's own or its template's.
		if inst, ok := routing.PeerInstance(cfg, peer); ok && c.off(routing.BGPInstancePath, inst) {
			continue
		}
		get := func(n string) schema.Value { v, _ := routing.PeerValue(reg, cfg, peer, n); return v }
		src, ok := peerSourceIn(peer.Get("remote-address").Str(), c.ifMatch)
		if !ok {
			continue
		}
		gtsm := ""
		if get("ttl-security").Bool() {
			gtsm = map[bool]string{true: " ip ttl 255", false: " ip6 hoplimit 255"}[src.v4]
		}
		add(fmt.Sprintf("%s%s tcp dport %d%s", src.match, "", get("local-port").Int(), gtsm))
		switch get("use-bfd").Str() {
		case "yes", "graceful":
			multihop := get("multihop").Str() == "yes" || get("multihop").Str() == "auto" && !routing.IsEBGP(reg, cfg, peer)
			add(bfdMatch(src, multihop))
		}
	}
	for _, b := range cfg.Rows(routing.BFDPath) {
		if c.off(routing.BFDPath, b) || b.Get("scope").Str() != "neighbor" {
			continue
		}
		if src, ok := peerSourceIn(b.Get("neighbor-address").Str(), c.ifMatch); ok {
			if d := b.Get("neighbor-interface").Str(); d != "" {
				src.match = c.ifMatch("iifname", d, false) + " " + src.match
			}
			add(bfdMatch(src, b.Get("neighbor-multihop").Bool()))
		}
	}
	for _, r := range ipfam.Routes(cfg) {
		if c.off(ipfam.RoutePathOf(r), r) || r.Get("check-gateway").Str() != "bfd" {
			continue
		}
		for _, g := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(g.Str())
			if src, ok := peerSourceIn(a.String(), c.ifMatch); ok && a.IsValid() {
				if dev != "" {
					src.match = c.ifMatch("iifname", dev, false) + " " + src.match
				}
				add(bfdMatch(src, false))
			}
		}
	}
	c.ospfRows(add)
	for _, r := range rows {
		c.implicit(p, ch, r+" "+c.ctr(p, "routing")+" accept", "routing-protocol")
	}
}

type source struct {
	match string
	v4    bool
}

// peerSource is the match for packets from a peer: its address, a link-local one on its interface,
// or any link-local one on a PPP interface for peer%<interface>.
func peerSource(s string) (source, bool) { return peerSourceIn(s, ifMatchText) }

// peerSourceIn is peerSource with the compiler's interface match, which takes a virtual MAC's
// macvlans with their parent: a peer that speaks to the virtual address arrives on the macvlan
// (A-3173).
func peerSourceIn(s string, ifMatch func(field, name string, neg bool) string) (source, bool) {
	host, dev, _ := strings.Cut(s, "%")
	if dev != "" && !schema.ValidZone(dev) {
		return source{}, false // the interface is written into a quoted string of the rule
	}
	if host == "peer" {
		return source{match: ifMatch("iifname", dev, false) + " ip6 saddr fe80::/10"}, dev != ""
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return source{}, false
	}
	a = a.Unmap()
	m := "ip saddr " + a.String()
	if a.Is6() {
		m = "ip6 saddr " + a.String()
	}
	if dev != "" {
		m = ifMatch("iifname", dev, false) + " " + m
	}
	return source{match: m, v4: a.Is4()}, true
}

// bfdMatch is RFC 5881's single-hop control, which must arrive with TTL 255, or RFC 5883's multihop.
func bfdMatch(src source, multihop bool) string {
	if multihop {
		return src.match + " udp dport 4784"
	}
	ttl := " ip6 hoplimit 255"
	if src.v4 {
		ttl = " ip ttl 255"
	}
	return src.match + " udp dport 3784" + ttl
}

// ospfRows allows OSPF on each interface row that isn't passive.
func (c *compiler) ospfRows(add func(string)) {
	cfg := c.c
	for _, ir := range cfg.Rows(routing.OSPFInterfacePath) {
		if c.off(routing.OSPFInterfacePath, ir) {
			continue
		}
		area, ok := cfg.Row(routing.OSPFAreaPath, ir.Get("area").Str())
		if !ok || c.off(routing.OSPFAreaPath, area) {
			continue
		}
		inst, ok := cfg.Row(routing.OSPFInstancePath, area.Get("instance").Str())
		if !ok || c.off(routing.OSPFInstancePath, inst) {
			continue
		}
		switch p := ir.Get("passive").Str(); {
		case p == "yes", (p == "" || p == "auto") && inst.Get("passive-default").Bool():
			continue
		}
		ifs, ok := ospfIfaceMatch(valueStrings(ir.Get("interfaces")))
		if !ok {
			continue
		}
		if ifs != "" {
			ifs += " "
		}
		// OSPFv3 speaks over IPv6 whichever family it carries (RFC 5838), so an instance of version 3 gets IPv6
		// rows even with address-family=ipv4.
		if inst.Get("version").Str() == "3" || routing.OSPFFamily(inst) == "ipv6" {
			add(ifs + "meta nfproto ipv6 meta l4proto 89 ip6 daddr { ff02::5, ff02::6 }")
			add(ifs + "meta nfproto ipv6 meta l4proto 89 fib daddr . iif type local")
		} else {
			add(ifs + "meta nfproto ipv4 meta l4proto 89 ip daddr { 224.0.0.5, 224.0.0.6 }")
			add(ifs + "meta nfproto ipv4 meta l4proto 89 fib daddr . iif type local")
		}
		// BFD's control packets are new connections to the box, not replies, so an interface that asks
		// for BFD needs its row too. The neighbours aren't known ahead: the interface is the match, as
		// OSPF's own row has it. OSPFv3 runs on IPv6 whatever it carries.
		if ir.Get("use-bfd").Bool() {
			if inst.Get("version").Str() == "3" {
				add(ifs + "meta nfproto ipv6 udp dport 3784 ip6 hoplimit 255")
			} else {
				add(ifs + "meta nfproto ipv4 udp dport 3784 ip ttl 255")
			}
		}
	}
}

// nftIface is what nft can say of an interface pattern. nft reads one wildcard, a * at the end of a name;
// BIRD's patterns take * and ? anywhere. exact is true when nft's reading is BIRD's. A pattern nft can't say
// becomes its longest literal prefix with a *, which is wider than BIRD's and so never drops what BIRD
// needs; with no literal prefix it is any interface (an empty name).
func nftIface(p string) (name string, exact bool) {
	i := strings.IndexAny(p, "*?")
	switch {
	case i < 0:
		return p, true
	case i == len(p)-1 && p[i] == '*':
		if i == 0 {
			return "", false // "*" alone is every interface: nft refuses it as a name
		}
		return p, true
	case i == 0:
		return "", false
	}
	return p[:i] + "*", false
}

// ospfIfaceMatch is the iifname part of an OSPF interface row: "" when it covers every interface. ok is
// false when the row has no pattern to include. An exclusion nft can't say exactly is left out, which makes
// the row wider than BIRD, never narrower.
func ospfIfaceMatch(items []string) (string, bool) {
	var pats, excl []string
	any := false
	for _, s := range items {
		if strings.HasPrefix(s, "-") {
			if n, exact := nftIface(s[1:]); exact {
				excl = append(excl, fmt.Sprintf("%q", n))
			}
			continue
		}
		n, _ := nftIface(s)
		if n == "" {
			any = true
			continue
		}
		pats = append(pats, fmt.Sprintf("%q", n))
	}
	if len(pats) == 0 && !any {
		return "", false
	}
	var parts []string
	if !any {
		sort.Strings(pats)
		parts = append(parts, "iifname { "+strings.Join(pats, ", ")+" }")
	}
	if len(excl) > 0 { // -name leaves an interface out of what the patterns match
		sort.Strings(excl)
		parts = append(parts, "iifname != { "+strings.Join(excl, ", ")+" }")
	}
	return strings.Join(parts, " "), true
}

func valueStrings(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}
