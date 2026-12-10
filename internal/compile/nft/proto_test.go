package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The protocol names nft takes from the C library's table go to it as numbers: Alpine's musl has no
// vrrp or l2tp, so nft refuses them, and its ipip is 94, not the 4 of Linux's ipip tunnels (the
// lab, nftables 1.1.6). Every name the schema takes is either a number here or one of nft's own
// keywords, on both families, in a positive match, a negated one and a service.
func TestProtocolNumbers(t *testing.T) {
	want := map[string]string{"gre": "47", "esp": "50", "ah": "51", "ipip": "4", "ipv6": "41", "ospf": "89", "vrrp": "112", "pim": "103", "igmp": "2", "l2tp": "115"}
	keywords := map[string]bool{"tcp": true, "udp": true, "icmp": true, "ipv6-icmp": true, "sctp": true, "udplite": true, "dccp": true}
	for _, p := range fw.ProtoNames() {
		if want[p] == "" && !keywords[p] {
			t.Errorf("%s is neither a number nor one of nft's own keywords here", p)
		}
	}
	var rules []map[string]any
	for p := range want {
		rules = append(rules, map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{p}, "name": "p-" + p})
	}
	rules = append(rules,
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"vrrp", "112"}, "name": "twice"},
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"!l2tp"}, "name": "neg"},
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "name": "kw"})
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: rules,
		"/interface/gre":  {{"name": "gre1", "remote-address": "198.51.100.7", "allow-from": []string{"WAN"}}},
		"/interface/ipip": {{"name": "ipip1", "remote-address": "198.51.100.8", "allow-from": []string{"WAN"}}},
		"/interface/sit":  {{"name": "sit1", "remote-address": "198.51.100.9", "allow-from": []string{"WAN"}}},
	})
	got := chain(t, o, "pair_LAN.WAN")
	for p, n := range want {
		if !strings.Contains(got, "meta l4proto "+n+" ") {
			t.Errorf("%s: no meta l4proto %s:\n%s", p, n, got)
		}
		if strings.Contains(got, "meta l4proto "+p+" ") {
			t.Errorf("%s went to nft as a name:\n%s", p, got)
		}
	}
	if strings.Contains(got, "{ 112, 112 }") || !strings.Contains(got, "meta l4proto != 115") || !strings.Contains(got, "meta l4proto tcp") {
		t.Errorf("a name and its number, a negation, a keyword:\n%s", got)
	}
	in := chain(t, o, "pair_WAN.self")
	for _, m := range []string{"meta l4proto 47", "meta l4proto 4 ", "meta l4proto 41"} {
		if !strings.Contains(in, m) {
			t.Errorf("tunnels' outer traffic: no %q:\n%s", m, in)
		}
	}
	for _, m := range []string{"l4proto gre", "l4proto ipip", "l4proto ipv6 "} {
		if strings.Contains(in, m) {
			t.Errorf("tunnels' outer traffic as a name, %q:\n%s", m, in)
		}
	}
}
