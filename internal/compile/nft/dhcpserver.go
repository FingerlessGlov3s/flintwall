package nft

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// dhcpRows are the implicit rows the DHCP servers and relays need, in the pair they're for: only on
// interfaces of the pair's zone that a server or relay runs on (04-firewall, implicit rows). A
// DHCPv4 client's first packets come from 0.0.0.0 to a broadcast, and replies to it go to an
// address it doesn't have yet, so conntrack can't pair them, and they need rows of their own.
func (c *compiler) dhcpRows(p fw.Pair, ch *Chain) {
	zone := p.From
	in := p.To == "self"
	if !in {
		zone = p.To
	}
	mine := map[string]bool{}
	for _, n := range c.zoneIfs[zone] {
		mine[n] = true
	}
	type set struct{ ifs, relays, servers []string }
	collect := func(path string, peers string) set {
		var s set
		for _, r := range c.c.Rows(path) {
			if c.off(path, r) || !mine[r.Get("interface").Str()] {
				continue
			}
			s.ifs = appendNew(s.ifs, r.Get("interface").Str())
			for _, it := range r.Get(peers).Items() {
				s.relays = appendNew(s.relays, it.Str())
			}
		}
		sort.Strings(s.ifs)
		sort.Strings(s.relays)
		return s
	}
	srv4, srv6 := collect("/ip/dhcp-server", "relay"), collect("/ipv6/dhcp-server", "relay")
	rel4, rel6 := collect("/ip/dhcp-relay", "servers"), collect("/ipv6/dhcp-relay", "servers")
	dir := "iifname"
	if !in {
		dir = "oifname"
	}
	ifs := func(names []string) string { return dir + " { " + quotedNames(names) + " }" }
	server := func(text string) { c.implicit(p, ch, text+" "+c.ctr(p, "dhcp-server")+" accept", "dhcp-server") }
	relay := func(text string) { c.implicit(p, ch, text+" "+c.ctr(p, "dhcp-relay")+" accept", "dhcp-relay") }
	if in {
		if len(srv4.ifs) > 0 {
			server(ifs(srv4.ifs) + " meta nfproto ipv4 udp sport 68 udp dport 67")
			if len(srv4.relays) > 0 {
				server(ifs(srv4.ifs) + " ip saddr { " + strings.Join(srv4.relays, ", ") + " } udp sport 67 udp dport 67")
			}
		}
		if len(srv6.ifs) > 0 {
			server(ifs(srv6.ifs) + " ip6 saddr fe80::/10 udp sport 546 udp dport 547")
			if len(srv6.relays) > 0 {
				server(ifs(srv6.ifs) + " ip6 saddr { " + strings.Join(srv6.relays, ", ") + " } udp sport 547 udp dport 547")
			}
		}
		if len(rel4.ifs) > 0 {
			relay(ifs(rel4.ifs) + " meta nfproto ipv4 udp dport 67")
		}
		if len(rel6.ifs) > 0 {
			relay(ifs(rel6.ifs) + " meta nfproto ipv6 udp dport 547")
		}
	} else {
		if len(srv4.ifs) > 0 {
			server(ifs(srv4.ifs) + " meta nfproto ipv4 udp sport 67 udp dport { 67, 68 }")
			if c.pingCheck(srv4.ifs) {
				server(ifs(srv4.ifs) + " icmp type echo-request")
			}
		}
		if len(srv6.ifs) > 0 {
			server(ifs(srv6.ifs) + " meta nfproto ipv6 udp sport 547 udp dport { 546, 547 }")
		}
		if len(rel4.ifs) > 0 {
			relay(ifs(rel4.ifs) + " meta nfproto ipv4 udp sport 67 udp dport 68")
		}
		if len(rel6.ifs) > 0 {
			relay(ifs(rel6.ifs) + " meta nfproto ipv6 udp sport 547 udp dport { 546, 547 }")
		}
	}
	// A relay's servers can be anywhere, so their side follows the servers' addresses, not the
	// zone: each relay's servers, in every pair to or from self.
	var to4 []string
	to6Up := map[string][]string{} // unicast and link-local IPv6 servers by the relay's upstream-interface (N-4)
	var mcastUp []string           // upstream-interfaces of relays with a multicast server
	for _, path := range []string{"/ip/dhcp-relay", "/ipv6/dhcp-relay"} {
		for _, r := range c.c.Rows(path) {
			if c.off(path, r) {
				continue
			}
			for _, it := range r.Get("servers").Items() {
				a, err := netip.ParseAddr(it.Str())
				switch {
				case err != nil:
				case a.Is4():
					to4 = appendNew(to4, a.String())
				case a.IsMulticast():
					// Replies come from a unicast address nobody can name, so the scope is the
					// interface they come in on. A relay with none (the schema refuses it) opens nothing.
					if up := r.Get("upstream-interface").Str(); up != "" {
						mcastUp = appendNew(mcastUp, up)
					}
				default:
					// Scoped to the upstream-interface like the multicast case; a relay with none
					// (the schema refuses it) opens nothing.
					if up := r.Get("upstream-interface").Str(); up != "" {
						to6Up[up] = appendNew(to6Up[up], a.String())
					}
				}
			}
		}
	}
	sort.Strings(to4)
	addr := "saddr"
	if !in {
		addr = "daddr"
	}
	if len(to4) > 0 {
		relay(fmt.Sprintf("ip %s { %s } udp sport 67 udp dport 67", addr, strings.Join(to4, ", ")))
	}
	ups := make([]string, 0, len(to6Up))
	for n := range to6Up {
		if mine[n] {
			ups = append(ups, n)
		}
	}
	sort.Strings(ups)
	for _, n := range ups {
		sort.Strings(to6Up[n])
		relay(fmt.Sprintf("%s ip6 %s { %s } udp sport 547 udp dport 547", ifs([]string{n}), addr, strings.Join(to6Up[n], ", ")))
	}
	// Only the upstream interfaces in this pair's zone, and only on them.
	var up []string
	for _, n := range mcastUp {
		if mine[n] {
			up = append(up, n)
		}
	}
	sort.Strings(up)
	if len(up) > 0 {
		if in {
			relay(ifs(up) + " meta nfproto ipv6 udp sport 547 udp dport 547")
		} else {
			relay(ifs(up) + " ip6 daddr ff05::1:3 udp dport 547")
		}
	}
}

// pingCheck says a server on one of these interfaces pings before it offers.
func (c *compiler) pingCheck(ifs []string) bool {
	for _, r := range c.c.Rows("/ip/dhcp-server") {
		if c.off("/ip/dhcp-server", r) {
			continue
		}
		v := r.Get("conflict-detection")
		on := v.IsZero() || v.Bool()
		for _, n := range ifs {
			if r.Get("interface").Str() == n && on {
				return true
			}
		}
	}
	return false
}

// quotedNames writes interface names as an nft set's elements.
func quotedNames(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Quote(n)
	}
	return strings.Join(out, ", ")
}

func appendNew(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}
