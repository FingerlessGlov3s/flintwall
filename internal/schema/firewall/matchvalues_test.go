package firewall_test

import (
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// Values the field regexes accept but nft, the kernel or the compiled meaning refuses. The
// limits here come from the protocols and from nft, not from the validator: a port, an MSS and a
// packet length fit 16 bits, a TTL or hop limit 8 bits, a DSCP 6 bits, an `every:index` counter
// needs index < every, a hash needs remainder < denominator, and a prefix length is at most 32
// (IPv4) or 128 (IPv6). Each bad value has a good neighbour as its control.
func TestMatchValueRanges(t *testing.T) {
	tcp := func(f m) cfgRow {
		g := m{"protocol": []string{"tcp"}}
		for k, v := range f {
			g[k] = v
		}
		return rule("LAN", "WAN", g)
	}
	v4 := func(f m) cfgRow {
		g := m{"family": "ipv4"}
		for k, v := range f {
			g[k] = v
		}
		return rule("LAN", "WAN", g)
	}
	v6 := func(f m) cfgRow {
		g := m{"family": "ipv6"}
		for k, v := range f {
			g[k] = v
		}
		return rule("LAN", "WAN", g)
	}
	for _, c := range []struct {
		name, code string
		bad, good  cfgRow
	}{
		{"dst-port above 65535", "E-FW-18", tcp(m{"dst-port": []string{"70000"}}), tcp(m{"dst-port": []string{"65535"}})},
		{"dst-port range high to low", "E-FW-18", tcp(m{"dst-port": []string{"2000-1000"}}), tcp(m{"dst-port": []string{"1000-2000"}})},
		{"src-port above 65535", "E-FW-18", tcp(m{"src-port": []string{"70000"}}), tcp(m{"src-port": []string{"65535"}})},
		{"src-port range high to low", "E-FW-18", v6(m{"protocol": []string{"udp"}, "src-port": []string{"2000-1000"}}), v6(m{"protocol": []string{"udp"}, "src-port": []string{"1000-2000"}})},
		{"tcp-mss above 65535", "E-FW-60", tcp(m{"tcp-mss": "99999"}), tcp(m{"tcp-mss": "65535"})},
		{"tcp-mss range high to low", "E-FW-60", tcp(m{"tcp-mss": "1460-536"}), tcp(m{"tcp-mss": "536-1460"})},
		{"tcp-mss negated above 65535", "E-FW-60", tcp(m{"tcp-mss": "!99999"}), tcp(m{"tcp-mss": "!1460"})},
		{"packet-size above 65535", "E-FW-60", v4(m{"packet-size": "99999"}), v4(m{"packet-size": "65535"})},
		{"packet-size range high to low", "E-FW-60", v6(m{"packet-size": "1500-1200"}), v6(m{"packet-size": "1200-1500"})},
		{"ttl above 255", "E-FW-60", v4(m{"ttl": "300"}), v4(m{"ttl": "255"})},
		{"ttl range high to low", "E-FW-60", v4(m{"ttl": "200-100"}), v4(m{"ttl": "100-200"})},
		{"ttl gt above 255", "E-FW-60", v4(m{"ttl": "gt:256"}), v4(m{"ttl": "gt:255"})},
		{"hop-limit above 255", "E-FW-60", v6(m{"hop-limit": "300"}), v6(m{"hop-limit": "255"})},
		{"hop-limit range high to low", "E-FW-60", v6(m{"hop-limit": "200-100"}), v6(m{"hop-limit": "100-200"})},
		{"nth every 0", "E-FW-60", tcp(m{"nth": "0:0"}), tcp(m{"nth": "1:0"})},
		{"nth index at every", "E-FW-60", tcp(m{"nth": "4:4"}), tcp(m{"nth": "4:3"})},
		{"nth index above every", "E-FW-60", tcp(m{"nth": "4:7"}), tcp(m{"nth": "4:0"})},
		{"hash-split denominator 0", "E-FW-60", tcp(m{"hash-split": "src-address:0:0"}), tcp(m{"hash-split": "src-address:1:0"})},
		{"hash-split remainder at denominator", "E-FW-60", tcp(m{"hash-split": "src-address+dst-port:3:5"}), tcp(m{"hash-split": "src-address+dst-port:3:2"})},
		{"symmetric-hash denominator 0", "E-FW-60", tcp(m{"symmetric-hash": "0:0"}), tcp(m{"symmetric-hash": "2:1"})},
		{"symmetric-hash remainder at denominator", "E-FW-60", tcp(m{"symmetric-hash": "2:2"}), tcp(m{"symmetric-hash": "2:1"})},
		{"connection-limit IPv4 prefix 33", "E-FW-60", tcp(m{"connection-limit": "100,33"}), tcp(m{"connection-limit": "100,32"})},
		{"connection-limit IPv4 prefix 99", "E-FW-60", tcp(m{"connection-limit": "100,99"}), tcp(m{"connection-limit": "100,24"})},
		{"connection-limit IPv6 prefix 129", "E-FW-60", tcp(m{"connection-limit": "100,24,129"}), tcp(m{"connection-limit": "100,24,128"})},
		{"connection-limit IPv6 prefix 999", "E-FW-60", tcp(m{"connection-limit": "100,24,999"}), tcp(m{"connection-limit": "100,24,64"})},
		{"mangle new-dscp 99", "E-FW-60", mangle(m{"chain": "forward", "action": "change-dscp", "new-dscp": "99"}), mangle(m{"chain": "forward", "action": "change-dscp", "new-dscp": "63"})},
		{"mangle new-ttl above 255", "E-FW-60", mangle(m{"chain": "forward", "action": "change-ttl", "new-ttl": "set:999"}), mangle(m{"chain": "forward", "action": "change-ttl", "new-ttl": "set:255"})},
		{"mangle new-hop-limit above 255", "E-FW-60", mangle(m{"chain": "forward", "action": "change-hop-limit", "family": "ipv6", "new-hop-limit": "set:999"}), mangle(m{"chain": "forward", "action": "change-hop-limit", "family": "ipv6", "new-hop-limit": "set:255"})},
		{"mangle match dst-port", "E-FW-18", mangle(m{"chain": "forward", "action": "change-dscp", "new-dscp": "46", "protocol": []string{"tcp"}, "dst-port": []string{"70000"}}), mangle(m{"chain": "forward", "action": "change-dscp", "new-dscp": "46", "protocol": []string{"tcp"}, "dst-port": []string{"7000"}})},
		{"NAT match tcp-mss", "E-FW-60", nat(m{"action": "masquerade", "out-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "tcp-mss": "99999"}), nat(m{"action": "masquerade", "out-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "tcp-mss": "1460"})},
	} {
		if !has(problems(t, wr(c.bad), nil, ""), c.code) {
			t.Errorf("%s: %s didn't fire", c.name, c.code)
		}
		if has(problems(t, wr(c.good), nil, ""), c.code) {
			t.Errorf("%s: %s fired on the control", c.name, c.code)
		}
	}
}

// The kernel refuses an IPv6 reassembly high threshold below the low one, and the low
// default is 3145728, so setting only the high one can be wrong too.
func TestFrag6ThresholdOrder(t *testing.T) {
	ct := func(f m) []cfgRow { return wr(row(fw.CTPath, f)) }
	for _, c := range []struct {
		name string
		bad  bool
		f    m
	}{
		{"high below low", true, m{"frag6-high-thresh": 1000, "frag6-low-thresh": 2000}},
		{"high below the default low", true, m{"frag6-high-thresh": 1000000}},
		{"low above the default high", true, m{"frag6-low-thresh": 5000000}},
		{"equal", false, m{"frag6-high-thresh": 2000, "frag6-low-thresh": 2000}},
		{"high above low", false, m{"frag6-high-thresh": 9000000, "frag6-low-thresh": 2000}},
		{"defaults", false, m{}},
	} {
		if got := has(problems(t, ct(c.f), nil, ""), "E-FW-61"); got != c.bad {
			t.Errorf("%s: E-FW-61 fired=%v, want %v", c.name, got, c.bad)
		}
	}
}
