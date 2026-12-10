//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
)

// procFile reads a file under /proc/sys/net in the box's namespace. sysctl(8) can't name the
// neighbour table's default entries, as it takes their dots for a path.
func procFile(rel string) reader {
	return func(b *Box, _ string) string {
		return strings.TrimSpace(b.NS.Run("cat", "/proc/sys/net/"+rel))
	}
}

// neighFlag reads whether an entry has a flag, which ip -j gives as a key with no value.
func neighFlag(addr, key string) reader {
	return func(b *Box, name string) string {
		var out []map[string]any
		if err := json.Unmarshal([]byte(b.NS.IP("-j", "neigh", "show", addr, "dev", name, "nud", "all")), &out); err != nil {
			b.t.Fatal(err)
		}
		for _, e := range out {
			if _, there := e[key]; there && e["dst"] == addr {
				return "yes"
			}
		}
		return ""
	}
}

// prefixRouteMetric reads the metric of the route the kernel makes for an address's prefix.
func prefixRouteMetric(dst string) reader {
	return func(b *Box, _ string) string {
		r := kRouteJSONAny(b, dst)
		if r == nil {
			return "no route"
		}
		return show(r["metric"])
	}
}

// kRouteJSONAny finds a route by destination in any table but local.
func kRouteJSONAny(b *Box, dst string) map[string]any {
	args := []string{"-j", "route", "show", "table", "main"}
	if strings.Contains(dst, ":") {
		args = append([]string{"-6"}, args...)
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(b.NS.IP(args...)), &out); err != nil {
		b.t.Fatal(err)
	}
	for _, r := range out {
		if r["dst"] == dst {
			return r
		}
	}
	return nil
}

func addrSetBackGroups() []sbGroup {
	lo := func(name string, more obj) func(x *Tx) {
		return func(x *Tx) {
			x.Add("/interface/loopback", merge(obj{"name": name}, more))
		}
	}
	return []sbGroup{
		{name: "address-v6", path: "/ipv6/address", iface: "sa6", base: obj{"address": "2001:db8:a1::1/64", "interface": "sa6", "no-dad": true}, extra: lo("sa6", nil),
			cases: []sbCase{
				{field: "route-metric", value: 66, read: addrField("2001:db8:a1::1", "metric"), want: "66", back: nil, wantBack: ""},
				{field: "route-metric", value: 66, read: prefixRouteMetric("2001:db8:a1::/64"), want: "66", back: nil, wantBack: "256"},
				{field: "proto", value: 98, read: addrField("2001:db8:a1::1", "protocol"), want: "0x62", back: nil, wantBack: ""},
				{field: "home", value: true, read: addrField("2001:db8:a1::1", "home"), want: "true", back: false, wantBack: ""},
				{field: "mngtmpaddr", value: true, read: addrField("2001:db8:a1::1", "mngtmpaddr"), want: "true", back: false, wantBack: ""},
			}},
		{name: "address-v4", path: "/ip/address", iface: "sa4", base: obj{"address": "192.0.2.1/24", "interface": "sa4"}, extra: lo("sa4", nil),
			cases: []sbCase{
				{field: "route-metric", value: 77, read: addrField("192.0.2.1", "metric"), want: "77", back: nil, wantBack: ""},
				{field: "route-metric", value: 77, read: prefixRouteMetric("192.0.2.0/24"), want: "77", back: nil, wantBack: ""},
				{field: "proto", value: 99, read: addrField("192.0.2.1", "protocol"), want: "0x63", back: nil, wantBack: ""},
			}},
		{name: "address-multicast", path: "/ip/address", iface: "sam", base: obj{"address": "224.1.1.1/32", "interface": "sam"}, extra: lo("sam", nil),
			cases: []sbCase{
				{field: "autojoin", value: true, read: addrField("224.1.1.1", "autojoin"), want: "true", back: false, wantBack: ""},
			}},
		{name: "address-peer-prefix", path: "/ip/address", iface: "sap", base: obj{"address": "192.0.2.10/32", "interface": "sap", "network": "198.51.100.0"}, extra: lo("sap", nil),
			cases: []sbCase{
				{field: "peer-prefix", value: 30, read: addrField("192.0.2.10", "prefixlen"), want: "30", back: nil, wantBack: "32"},
			}},
		{name: "address-peer-prefix-v6", path: "/ipv6/address", iface: "sap6", base: obj{"address": "2001:db8:1::1/128", "interface": "sap6", "network": "2001:db8:2::", "no-dad": true}, extra: lo("sap6", nil),
			cases: []sbCase{
				{field: "peer-prefix", value: 64, read: addrField("2001:db8:1::1", "prefixlen"), want: "64", back: nil, wantBack: "128"},
			}},
		// The host part from the loopback's own address: 02:00:00:00:00:42 flips to 00, and ff:fe goes in the middle.
		{name: "address-eui-64", path: "/ipv6/address", iface: "sae", base: obj{"address": "2001:db8:a2::/64", "interface": "sae", "no-dad": true}, extra: lo("sae", obj{"mac-address": "02:00:00:00:00:42"}),
			cases: []sbCase{
				{field: "eui-64", value: true, read: addrPresent("2001:db8:a2::ff:fe00:42"), want: "yes", back: false, wantBack: "no"},
			}},
	}
}

// optimistic only shows while duplicate detection runs, so it's read then: with DAD on and slow,
// against the same address without it, which is tentative and not optimistic. Both interfaces
// have optimistic-dad, which the kernel needs before it keeps the flag (E-ADDR-OPTIMISTIC).
func TestOptimisticAddress(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	// A cable, as there's no duplicate detection on a device with no ARP, as a loopback is.
	veth(t, b.NS, "sop0", peer, "sq0")
	veth(t, b.NS, "sop1", peer, "sq1")
	b.Start()
	for _, opt := range []bool{false, true} {
		name := map[bool]string{false: "sop0", true: "sop1"}[opt]
		x := b.Begin()
		x.Add("/ipv6/settings/interface", obj{"interface": name, "accept-dad": "2", "dad-transmits": 10, "optimistic-dad": true})
		x.Commit()
		if got := b.NS.Sysctl("net.ipv6.conf." + name + ".accept_dad"); got != "2" {
			t.Fatalf("%s: accept-dad 2 should be in the kernel, it has %q", name, got)
		}
		y := b.Begin()
		y.Add("/ipv6/address", obj{"address": "2001:db8:a3::1/64", "interface": name, "optimistic": opt})
		y.Commit()
		a := addrJSON(b, name, "2001:db8:a3::1")
		if a["tentative"] != true {
			t.Fatalf("%s: duplicate detection should still be running, so nothing here can be seen: %v", name, a)
		}
		if got := a["optimistic"] == true; got != opt {
			t.Errorf("optimistic=%v: the kernel says optimistic %v: %v", opt, got, a)
		}
	}
}

func ipSetBackGroups() []sbGroup {
	return []sbGroup{
		{name: "neighbor-v6", path: "/ipv6/neighbor", iface: "snb", base: obj{"address": "2001:db8:9::5", "interface": "snb", "mac-address": "02:00:00:00:00:09"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "snb"}) },
			cases: []sbCase{
				{field: "router", value: true, read: neighFlag("2001:db8:9::5", "router"), want: "yes", back: false, wantBack: ""},
				{field: "extern-learn", value: true, read: neighFlag("2001:db8:9::5", "extern_learn"), want: "yes", back: false, wantBack: ""},
				{field: "managed", value: true, also: obj{"mac-address": nil}, read: neighFlag("2001:db8:9::5", "managed"), want: "yes", back: false, alsoBack: obj{"mac-address": "02:00:00:00:00:09"}, wantBack: ""},
			}},
		{name: "neighbor-v4", path: "/ip/neighbor", iface: "snb4", base: obj{"address": "192.0.2.5", "interface": "snb4", "mac-address": "02:00:00:00:00:0a"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "snb4"}) },
			cases: []sbCase{
				{field: "extern-learn", value: true, read: neighFlag("192.0.2.5", "extern_learn"), want: "yes", back: false, wantBack: ""},
				{field: "managed", value: true, also: obj{"mac-address": nil}, read: neighFlag("192.0.2.5", "managed"), want: "yes", back: false, alsoBack: obj{"mac-address": "02:00:00:00:00:0a"}, wantBack: ""},
			}},
		{name: "settings-global-v4", path: "/ip/settings", iface: "sset", extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "sset"}) }, cases: []sbCase{
			{field: "tcp-timestamps", value: "no", read: sysctl("net.ipv4.tcp_timestamps"), want: "0", back: "random-offset", wantBack: "1"},
			{field: "tcp-timestamps", value: "yes", read: sysctl("net.ipv4.tcp_timestamps"), want: "2", back: "random-offset", wantBack: "1"},
			{field: "tcp-mtu-probing", value: "always", read: sysctl("net.ipv4.tcp_mtu_probing"), want: "2", back: "no", wantBack: "0"},
			{field: "multipath-hash-fields", value: 0x37, read: sysctl("net.ipv4.fib_multipath_hash_fields"), want: "55", back: 7, wantBack: "7"},
			{field: "local-reserved-ports", value: []string{"9000-9010", "8080", "9011"}, read: sysctl("net.ipv4.ip_local_reserved_ports"), want: "8080,9000-9011", back: nil, wantBack: ""},
			{field: "unprivileged-port-start", value: 80, read: sysctl("net.ipv4.ip_unprivileged_port_start"), want: "80", back: 1024, wantBack: "1024"},
			{field: "ip-dynaddr", value: "verbose", read: sysctl("net.ipv4.ip_dynaddr"), want: "2", back: "no", wantBack: "0"},
			{field: "min-pmtu", value: 1000, read: sysctl("net.ipv4.route.min_pmtu"), want: "1000", back: 552, wantBack: "552"},
			{field: "forward-use-pmtu", value: true, read: sysctl("net.ipv4.ip_forward_use_pmtu"), want: "1", back: false, wantBack: "0"},
			{field: "default-ttl", value: 33, read: sysctl("net.ipv4.ip_default_ttl"), want: "33", back: 64, wantBack: "64"},
			{field: "tcp-fwmark-accept", value: true, read: sysctl("net.ipv4.tcp_fwmark_accept"), want: "1", back: false, wantBack: "0"},
			{field: "icmp-rate-mask", value: 6169, read: sysctl("net.ipv4.icmp_ratemask"), want: "6169", back: 6168, wantBack: "6168"},
			{field: "icmp-echo-ignore-all", value: true, read: sysctl("net.ipv4.icmp_echo_ignore_all"), want: "1", back: false, wantBack: "0"},
			{field: "icmp-ignore-bogus-errors", value: false, read: sysctl("net.ipv4.icmp_ignore_bogus_error_responses"), want: "0", back: true, wantBack: "1"},
			{field: "frag-high-thresh", value: 5000000, read: sysctl("net.ipv4.ipfrag_high_thresh"), want: "5000000", back: nil, wantBack: "4194304"},
			{field: "frag-time", value: 60, read: sysctl("net.ipv4.ipfrag_time"), want: "60", back: nil, wantBack: "30"},
		}},
		{name: "settings-global-v6", path: "/ipv6/settings", iface: "sset6", extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "sset6"}) }, cases: []sbCase{
			{field: "multipath-hash-fields", value: 0x37, read: sysctl("net.ipv6.fib_multipath_hash_fields"), want: "55", back: 7, wantBack: "7"},
			{field: "hop-limit", value: 44, read: sysctl("net.ipv6.conf.default.hop_limit"), want: "44", back: 64, wantBack: "64"},
			{field: "hop-limit", value: 44, read: sysctl("net.ipv6.conf.%s.hop_limit"), want: "44", back: 64, wantBack: "64", on: "sset6"},
			{field: "icmp-rate-limit", value: 200, read: sysctl("net.ipv6.icmp.ratelimit"), want: "200", back: 100, wantBack: "100"},
			{field: "icmp-echo-ignore-all", value: true, read: sysctl("net.ipv6.icmp.echo_ignore_all"), want: "1", back: false, wantBack: "0"},
			{field: "icmp-rate-mask", value: []string{"0-1", "3-127", "200"}, read: sysctl("net.ipv6.icmp.ratemask"), want: "0-1,3-127,200", back: nil, wantBack: "0-1,3-127"},
			{field: "frag-high-thresh", value: 5000000, read: sysctl("net.ipv6.ip6frag_high_thresh"), want: "5000000", back: nil, wantBack: "4194304"},
			{field: "frag-time", value: 90, read: sysctl("net.ipv6.ip6frag_time"), want: "90", back: nil, wantBack: "60"},
			{field: "route-max-size", value: 100000, read: sysctl("net.ipv6.route.max_size"), want: "100000", back: nil, wantBack: "2147483647"},
		}},
		{name: "settings-interface-v4", path: "/ip/settings/interface", iface: "ssi", base: obj{"interface": "ssi"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "ssi"}) },
			cases: []sbCase{
				{field: "arp-accept", value: "2", read: sysctl("net.ipv4.conf.%s.arp_accept"), want: "2", back: "0", wantBack: "0"},
				{field: "arp-notify", value: true, read: sysctl("net.ipv4.conf.%s.arp_notify"), want: "1", back: false, wantBack: "0"},
				{field: "arp-evict-nocarrier", value: false, read: sysctl("net.ipv4.conf.%s.arp_evict_nocarrier"), want: "0", back: true, wantBack: "1"},
				{field: "drop-gratuitous-arp", value: true, read: sysctl("net.ipv4.conf.%s.drop_gratuitous_arp"), want: "1", back: false, wantBack: "0"},
				{field: "proxy-arp-pvlan", value: true, read: sysctl("net.ipv4.conf.%s.proxy_arp_pvlan"), want: "1", back: false, wantBack: "0"},
				{field: "arp-timeout", value: "1m", read: sysctl("net.ipv4.neigh.%s.base_reachable_time_ms"), want: "60000", back: nil, wantBack: "30000"},
				{field: "accept-local", value: true, read: sysctl("net.ipv4.conf.%s.accept_local"), want: "1", back: false, wantBack: "0"},
				{field: "route-localnet", value: true, read: sysctl("net.ipv4.conf.%s.route_localnet"), want: "1", back: false, wantBack: "0"},
				{field: "shared-media", value: false, read: sysctl("net.ipv4.conf.%s.shared_media"), want: "0", back: nil, wantBack: "1"},
				{field: "drop-unicast-in-l2-multicast", value: true, read: sysctl("net.ipv4.conf.%s.drop_unicast_in_l2_multicast"), want: "1", back: false, wantBack: "0"},
				{field: "medium-id", value: 5, read: sysctl("net.ipv4.conf.%s.medium_id"), want: "5", back: 0, wantBack: "0"},
			}},
		{name: "settings-interface-v6", path: "/ipv6/settings/interface", iface: "ssi6", base: obj{"interface": "ssi6"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "ssi6"}) },
			cases: []sbCase{
				{field: "neighbor-timeout", value: "1m", read: sysctl("net.ipv6.neigh.%s.base_reachable_time_ms"), want: "60000", back: nil, wantBack: "30000"},
				// accept-ra is 0, so this follows it to 0 unless set.
				{field: "accept-ra-mtu", value: true, read: sysctl("net.ipv6.conf.%s.accept_ra_mtu"), want: "1", back: nil, wantBack: "0"},
				{field: "accept-ra-rt-info-max-plen", value: 64, read: sysctl("net.ipv6.conf.%s.accept_ra_rt_info_max_plen"), want: "64", back: 0, wantBack: "0"},
				{field: "use-tempaddr", value: "prefer", read: sysctl("net.ipv6.conf.%s.use_tempaddr"), want: "2", back: "no", wantBack: "0"},
				{field: "dad-transmits", value: 3, read: sysctl("net.ipv6.conf.%s.dad_transmits"), want: "3", back: 1, wantBack: "1"},
				{field: "router-solicitations", value: 5, read: sysctl("net.ipv6.conf.%s.router_solicitations"), want: "5", back: -1, wantBack: "-1"},
				{field: "ndisc-notify", value: true, read: sysctl("net.ipv6.conf.%s.ndisc_notify"), want: "1", back: false, wantBack: "0"},
				{field: "optimistic-dad", value: true, read: sysctl("net.ipv6.conf.%s.optimistic_dad"), want: "1", back: false, wantBack: "0"},
				{field: "use-optimistic", value: true, read: sysctl("net.ipv6.conf.%s.use_optimistic"), want: "1", back: false, wantBack: "0"},
				{field: "drop-unsolicited-na", value: true, read: sysctl("net.ipv6.conf.%s.drop_unsolicited_na"), want: "1", back: false, wantBack: "0"},
				{field: "accept-untracked-na", value: "2", read: sysctl("net.ipv6.conf.%s.accept_untracked_na"), want: "2", back: "0", wantBack: "0"},
				{field: "mtu", value: 1400, read: sysctl("net.ipv6.conf.%s.mtu"), want: "1400", back: nil, wantBack: "1500"},
			}},
	}
}

// T-SET-1 for A-118's IP settings, each read back from its sysctl and set back, with the
// kernel's own default as the control.
func TestIPSettingsSetBack(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	cases := 0
	for _, g := range append(ipSetBackGroups(), addrSetBackGroups()...) {
		t.Run(g.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			x := b.Begin()
			if g.extra != nil {
				g.extra(x)
			}
			sel := ""
			if g.base != nil {
				sel = x.Add(g.path, g.base)
			}
			x.Commit()
			for _, c := range g.cases {
				cases++
				runSetBack(t, b, g.path, sel, g.iface, c)
			}
		})
		b.t, b.NS.t = t, t
	}
	t.Logf("T-SET-1: %d IP settings set, read back and set back", cases)
}

// default-ttl and ipv6-hop-limit, read from this box's own packets on the wire, with the
// kernel's 64 before them as the control.
func TestTTLAndHopLimitOnTheWire(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "tw1", peer, "tw2")
	b.Start()
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "tw1")
	b.NS.IP("addr", "add", "2001:db8:7::1/64", "dev", "tw1", "nodad")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "tw2")
	peer.IP("addr", "add", "2001:db8:7::2/64", "dev", "tw2", "nodad")
	seen := func(filter, word string) string {
		stop := capture(t, peer, "tw2", filter)
		b.NS.Ping("192.0.2.2")
		b.NS.Ping("2001:db8:7::2")
		for _, l := range stop() {
			if i := strings.Index(l, word+" "); i >= 0 {
				return strings.Trim(strings.Fields(l[i+len(word):])[0], ",")
			}
		}
		return "none"
	}
	if got := seen("icmp and src 192.0.2.1", "ttl"); got != "64" {
		t.Errorf("the control: before anything's set, the box sends TTL %s, not the kernel's 64", got)
	}
	if got := seen("icmp6 and src 2001:db8:7::1", "hlim"); got != "64" {
		t.Errorf("the control: before anything's set, the box sends hop limit %s, not the kernel's 64", got)
	}
	x := b.Begin()
	x.Set("/ip/settings", "", obj{"default-ttl": 33})
	x.Set("/ipv6/settings", "", obj{"hop-limit": 44})
	x.Commit()
	if got := seen("icmp and src 192.0.2.1", "ttl"); got != "33" {
		t.Errorf("default-ttl 33: the box sends TTL %s", got)
	}
	if got := seen("icmp6 and src 2001:db8:7::1", "hlim"); got != "44" {
		t.Errorf("ipv6-hop-limit 44: the box sends hop limit %s", got)
	}
}
