package nft

import (
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A DHCPv6 relay with a multicast server accepts the servers' replies (UDP 547 to 547) only on
// its upstream-interface, in the pair for that interface's zone, and sends to the multicast group only
// out of it. Every other zone, and the zone's other interfaces, get no such row. The expected text is
// written by hand.
func TestRelay6MulticastServerIsScopedToUpstream(t *testing.T) {
	rows := rule()
	rows["/ipv6/dhcp-relay"] = []map[string]any{{"name": "r6", "interface": "lan0", "servers": []string{"ff05::1:3"}, "upstream-interface": "wan0"}}
	o := compile(t, rows)

	// Positive controls: the reply on the upstream interface, and the send out of it.
	wanIn := chain(t, o, "pair_WAN.self")
	has(t, wanIn, `iifname { "wan0" } meta nfproto ipv6 udp sport 547 udp dport 547`)
	has(t, chain(t, o, "pair_self.WAN"), `oifname { "wan0" } ip6 daddr ff05::1:3 udp dport 547`)
	// The clients' side is unchanged.
	has(t, chain(t, o, "pair_LAN.self"), `iifname { "lan0" } meta nfproto ipv6 udp dport 547`)

	// Denies: the zone's other interface, and the other zone, take no server reply.
	hasNot(t, wanIn, `wan1`)
	lanIn := chain(t, o, "pair_LAN.self")
	hasNot(t, lanIn, `udp sport 547`)
	hasNot(t, chain(t, o, "pair_self.LAN"), `ff05::1:3`)
	// No row is left that takes UDP 547 from any interface.
	for _, name := range []string{"pair_WAN.self", "pair_LAN.self"} {
		for _, r := range flatRules(o, o.Chain(name)) {
			if containsAll(r.Text, "udp sport 547", "udp dport 547") && !containsAll(r.Text, "iifname {") {
				t.Errorf("%s: unscoped reply row %q", name, r.Text)
			}
		}
	}
}

// Without an upstream-interface (which the schema refuses) nothing is opened: fail closed.
func TestRelay6MulticastWithoutUpstreamOpensNothing(t *testing.T) {
	rows := rule()
	rows["/ipv6/dhcp-relay"] = []map[string]any{{"name": "r6", "interface": "lan0", "servers": []string{"ff05::1:3"}}}
	o := compile(t, rows)
	for _, name := range []string{"pair_WAN.self", "pair_LAN.self"} {
		hasNot(t, chain(t, o, name), `udp sport 547`)
	}
	hasNot(t, chain(t, o, "pair_self.WAN"), `ff05::1:3`)
	_ = fw.ZonePath
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !contains(s, p) {
			return false
		}
	}
	return true
}

func contains(s, p string) bool {
	for i := 0; i+len(p) <= len(s); i++ {
		if s[i:i+len(p)] == p {
			return true
		}
	}
	return false
}

// N-4: a DHCPv6 relay with a unicast or link-local server takes the server's replies only on its
// upstream-interface, and sends to it only out of it. Expected text is written by hand.
func TestRelay6UnicastServerIsScopedToUpstream(t *testing.T) {
	rows := rule()
	rows["/ipv6/dhcp-relay"] = []map[string]any{
		{"name": "r6", "interface": "lan0", "servers": []string{"2001:db8:ff::2", "fe80::2"}, "upstream-interface": "wan0"},
	}
	o := compile(t, rows)
	wanIn, wanOut := chain(t, o, "pair_WAN.self"), chain(t, o, "pair_self.WAN")
	// Positive controls.
	has(t, wanIn, `iifname { "wan0" } ip6 saddr { 2001:db8:ff::2, fe80::2 } udp sport 547 udp dport 547`)
	has(t, wanOut, `oifname { "wan0" } ip6 daddr { 2001:db8:ff::2, fe80::2 } udp sport 547 udp dport 547`)
	// Denies: no pair of another zone mentions the server, and no row for it is unscoped.
	hasNot(t, chain(t, o, "pair_LAN.self"), `2001:db8:ff::2`)
	hasNot(t, chain(t, o, "pair_self.LAN"), `2001:db8:ff::2`)
	for _, name := range []string{"pair_WAN.self", "pair_self.WAN", "pair_LAN.self", "pair_self.LAN"} {
		for _, r := range flatRules(o, o.Chain(name)) {
			if contains(r.Text, "2001:db8:ff::2") && !contains(r.Text, "ifname {") {
				t.Errorf("%s: unscoped server row %q", name, r.Text)
			}
		}
	}
}

func TestRelay6UnicastWithoutUpstreamOpensNothing(t *testing.T) {
	rows := rule()
	rows["/ipv6/dhcp-relay"] = []map[string]any{{"name": "r6", "interface": "lan0", "servers": []string{"2001:db8:ff::2"}}}
	o := compile(t, rows)
	for _, name := range []string{"pair_WAN.self", "pair_self.WAN", "pair_LAN.self", "pair_self.LAN"} {
		hasNot(t, chain(t, o, name), `2001:db8:ff::2`)
	}
}
