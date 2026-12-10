//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// sbCase is one setting set and set back. The control is what the kernel has before: it has
// to be the default, or what the case is told to expect, and differ from what's set, so the
// case can fail either way.
type sbCase struct {
	field string
	value any
	read  reader
	want  string
	// back is the value written to set it back, and wantBack what the kernel then has. An empty
	// wantBack means whatever was there before.
	back     any
	wantBack string
	// also and alsoBack go in the same commits, where a setting needs another.
	also, alsoBack obj
	// on reads something other than the row's own interface.
	on string
}

type sbGroup struct {
	name, path, iface string
	base              obj
	extra             func(x *Tx)
	cases             []sbCase
}

// bridgeLink reads a port with bridge -d -j, which has fields ip leaves out.
func bridgeLink(key string) reader {
	return func(b *Box, name string) string {
		var out []map[string]any
		if err := json.Unmarshal([]byte(b.NS.Run("bridge", "-d", "-j", "link", "show", "dev", name)), &out); err != nil || len(out) != 1 {
			b.t.Fatalf("bridge -d -j link show %s: %v", name, err)
		}
		return show(out[0][key])
	}
}

// vlanGlobal reads one VLAN's own options with bridge vlan global show.
func vlanGlobal(vid int, key string) reader {
	return func(b *Box, name string) string {
		var out []struct {
			Vlans []map[string]any `json:"vlans"`
		}
		if err := json.Unmarshal([]byte(b.NS.Run("bridge", "-j", "vlan", "global", "show", "dev", name)), &out); err != nil {
			b.t.Fatalf("bridge vlan global show %s: %v", name, err)
		}
		for _, d := range out {
			for _, v := range d.Vlans {
				lo, hi := num(v["vlan"]), num(v["vlanEnd"])
				if hi == 0 {
					hi = lo
				}
				if vid >= lo && vid <= hi {
					return show(v[key])
				}
			}
		}
		return "absent"
	}
}

// selfPVID reads whether a bridge's own port has a pvid.
func selfPVID(b *Box, name string) string {
	if strings.Contains(b.NS.Run("bridge", "-j", "vlan", "show", "dev", name), "PVID") {
		return "yes"
	}
	return "no"
}

func linkSetBackGroups() []sbGroup {
	return []sbGroup{
		{name: "bridge", path: "/interface/bridge", iface: "sbr", base: obj{"name": "sbr"}, cases: []sbCase{
			{field: "ether-type", value: "0x88a8", read: data("vlan_protocol"), want: "802.1ad", back: "0x8100", wantBack: "802.1Q"},
			{field: "group-fwd-mask", value: 0x4000, read: data("group_fwd_mask"), want: "0x4000", back: 0, wantBack: "0"},
			{field: "no-linklocal-learn", value: true, read: data("no_linklocal_learn"), want: "1", back: false, wantBack: "0"},
			{field: "max-learned-entries", value: 100, read: data("fdb_max_learned"), want: "100", back: "unlimited", wantBack: "0"},
			{field: "multicast-querier", value: true, read: data("mcast_querier"), want: "1", back: false, wantBack: "0"},
			{field: "querier-uses-bridge-address", value: true, read: data("mcast_query_use_ifaddr"), want: "1", back: false, wantBack: "0"},
			{field: "multicast-router", value: "permanent", read: data("mcast_router"), want: "2", back: "temporary-query", wantBack: "1"},
			{field: "multicast-router", value: "no", read: data("mcast_router"), want: "0", back: "temporary-query", wantBack: "1"},
			{field: "igmp-version", value: "3", read: data("mcast_igmp_version"), want: "3", back: "2", wantBack: "2"},
			{field: "mld-version", value: "2", read: data("mcast_mld_version"), want: "2", back: "1", wantBack: "1"},
			{field: "last-member-query-count", value: 5, read: data("mcast_last_member_cnt"), want: "5", back: 2, wantBack: "2"},
			{field: "last-member-interval", value: "2s", read: data("mcast_last_member_intvl"), want: "200", back: "1s", wantBack: "100"},
			{field: "membership-interval", value: "5m", read: data("mcast_membership_intvl"), want: "30000", back: "4m20s", wantBack: "26000"},
			{field: "querier-interval", value: "5m", read: data("mcast_querier_intvl"), want: "30000", back: "4m15s", wantBack: "25500"},
			{field: "query-interval", value: "1m", read: data("mcast_query_intvl"), want: "6000", back: "2m5s", wantBack: "12500"},
			{field: "query-response-interval", value: "5s", read: data("mcast_query_response_intvl"), want: "500", back: "10s", wantBack: "1000"},
			{field: "startup-query-count", value: 4, read: data("mcast_startup_query_cnt"), want: "4", back: 2, wantBack: "2"},
			{field: "startup-query-interval", value: "10s", read: data("mcast_startup_query_intvl"), want: "1000", back: "31s250ms", wantBack: "3125"},
			// Not a power of two: the kernel takes any limit (A-191).
			{field: "mcast-hash-max", value: 1000, read: data("mcast_hash_max"), want: "1000", back: 4096, wantBack: "4096"},
			{field: "vlan-stats", value: true, read: data("vlan_stats_enabled"), want: "1", back: false, wantBack: "0"},
			{field: "vlan-stats-per-port", value: true, read: data("vlan_stats_per_port"), want: "1", back: false, wantBack: "0"},
			{field: "mcast-stats", value: true, read: data("mcast_stats_enabled"), want: "1", back: false, wantBack: "0"},
			{field: "mcast-vlan-snooping", value: true, also: obj{"vlan-filtering": true}, read: data("mcast_vlan_snooping"), want: "1", back: false, alsoBack: obj{"vlan-filtering": false}, wantBack: "0"},
			{field: "frame-types", value: "admit-only-vlan-tagged", also: obj{"vlan-filtering": true}, read: selfPVID, want: "no", back: "admit-all", wantBack: "yes"},
		}},
		{name: "bridge-port", path: "/interface/bridge/port", iface: "sp1", base: obj{"interface": "sp1", "bridge": "sbq"},
			extra: func(x *Tx) {
				x.Add("/interface/bridge", obj{"name": "sbq"})
				x.Add("/interface/bridge/port", obj{"interface": "sp2", "bridge": "sbq"})
			},
			cases: []sbCase{
				{field: "fast-leave", value: true, read: slaveData("fastleave"), want: "true", back: false, wantBack: "false"},
				{field: "multicast-router", value: "permanent", read: slaveData("multicast_router"), want: "2", back: "temporary-query", wantBack: "1"},
				{field: "mcast-to-unicast", value: true, read: slaveData("mcast_to_unicast"), want: "true", back: false, wantBack: "false"},
				{field: "mcast-max-groups", value: 5, read: bridgeLink("mcast_max_groups"), want: "5", back: 0, wantBack: "0"},
				{field: "isolated", value: true, read: slaveData("isolated"), want: "true", back: false, wantBack: "false"},
				{field: "proxy-arp", value: true, read: slaveData("proxy_arp"), want: "true", back: false, wantBack: "false"},
				{field: "neigh-suppress", value: true, read: slaveData("neigh_suppress"), want: "true", back: false, wantBack: "false"},
				{field: "locked", value: true, read: slaveData("locked"), want: "true", back: false, wantBack: "false"},
				{field: "mab", value: true, also: obj{"locked": true}, read: slaveData("mab"), want: "true", back: false, alsoBack: obj{"locked": false}, wantBack: "false"},
				{field: "backup-port", value: "sp2", read: bridgeLink("backup_port"), want: "sp2", back: nil, wantBack: ""},
				{field: "group-fwd-mask", value: 0x4000, read: slaveData("group_fwd_mask"), want: "0x4000", back: 0, wantBack: "0"},
			}},
		{name: "bridge-vlan", path: "/interface/bridge/vlan", iface: "sbv", base: obj{"bridge": "sbv", "vlan-ids": []string{"30"}, "tagged": []string{"sbv"}},
			extra: func(x *Tx) {
				x.Add("/interface/bridge", obj{"name": "sbv", "vlan-filtering": true, "mcast-vlan-snooping": true})
			},
			cases: []sbCase{
				{field: "mcast-snooping", value: true, read: vlanGlobal(30, "mcast_snooping"), want: "1", back: false, wantBack: "0"},
				{field: "mcast-querier", value: true, read: vlanGlobal(30, "mcast_querier"), want: "1", back: false, wantBack: "0"},
				{field: "mcast-igmp-version", value: "3", read: vlanGlobal(30, "mcast_igmp_version"), want: "3", back: "2", wantBack: "2"},
				{field: "mcast-mld-version", value: "2", read: vlanGlobal(30, "mcast_mld_version"), want: "2", back: "1", wantBack: "1"},
			}},
		{name: "bond", path: "/interface/bond", iface: "sbo", base: obj{"name": "sbo", "mode": "802.3ad", "slaves": []string{"sp3"}}, cases: []sbCase{
			{field: "lacp-user-key", value: 5, read: data("ad_user_port_key"), want: "5", back: 0, wantBack: "0"},
			{field: "coupled-control", value: false, read: data("coupled_control"), want: "false", back: true, wantBack: "true"},
			{field: "broadcast-neighbor", value: true, read: data("broadcast_neighbor"), want: "true", back: false, wantBack: "false"},
			{field: "resend-igmp", value: 3, read: data("resend_igmp"), want: "3", back: 1, wantBack: "1"},
			{field: "member-queue-id", value: []string{"sp3=2"}, read: slaveData("queue_id"), want: "2", back: []string{"sp3=0"}, wantBack: "0", on: "sp3"},
		}},
		{name: "vlan", path: "/interface/vlan", iface: "svl", base: obj{"name": "svl", "vlan-id": 40, "parent": "sp4"},
			extra: func(x *Tx) { x.Add("/interface/ethernet", obj{"default-name": "sp4"}) },
			cases: []sbCase{
			{field: "mac-address", value: "02:00:00:00:00:99", read: link("address"), want: "02:00:00:00:00:99", back: nil},
			{field: "mvrp", value: true, read: hasFlag("flags", "MVRP"), want: "yes", back: false, wantBack: "no"},
			{field: "ingress-qos-map", value: []string{"1:2", "3:4"}, read: data("ingress_qos"), want: `{"from":1,"to":2},{"from":3,"to":4}`, back: nil, wantBack: ""},
			{field: "egress-qos-map", value: []string{"2:5", "6:1"}, read: data("egress_qos"), want: `{"from":2,"to":5},{"from":6,"to":1}`, back: nil, wantBack: ""},
			// Taking one mapping out of two leaves the other, as the kernel needs telling.
			{field: "egress-qos-map", value: []string{"2:5"}, also: obj{}, read: data("egress_qos"), want: `{"from":2,"to":5}`, back: nil, wantBack: ""},
		}},
		{name: "vlan-on-bridge", path: "/interface/vlan", iface: "svb", base: obj{"name": "svb", "vlan-id": 41, "parent": "sbb"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "sbb"}) },
			cases: []sbCase{
				{field: "bridge-binding", value: true, read: hasFlag("flags", "BRIDGE_BINDING"), want: "yes", back: false, wantBack: "no"},
			}},
		{name: "vxlan-v6", path: "/interface/vxlan", iface: "svx6", base: obj{"name": "svx6", "vni": 300, "local-address": "2001:db8::1"}, cases: []sbCase{
			{field: "flowlabel", value: 0x12345, read: data("label"), want: "0x12345", back: 0, wantBack: ""}, // ip leaves out a label of 0
			{field: "udp6-zero-checksum-tx", value: true, read: data("udp_zero_csum6_tx"), want: "true", back: false, wantBack: "false"},
			{field: "udp6-zero-checksum-rx", value: true, read: data("udp_zero_csum6_rx"), want: "true", back: false, wantBack: "false"},
			{field: "rem-csum", value: "both", read: data("remcsum_tx"), want: "true", back: "none", wantBack: "false"},
			{field: "rem-csum", value: "rx", read: data("remcsum_rx"), want: "true", back: "none", wantBack: "false"},
			{field: "rsc", value: true, read: data("rsc"), want: "true", back: false, wantBack: "false"},
		}},
		{name: "vxlan-v4", path: "/interface/vxlan", iface: "svx4", base: obj{"name": "svx4", "vni": 301, "local-address": "198.51.100.1"}, cases: []sbCase{
			{field: "rem-csum", value: "tx", read: data("remcsum_tx"), want: "true", back: "none", wantBack: "false"},
			{field: "rsc", value: true, read: data("rsc"), want: "true", back: false, wantBack: "false"},
		}},
		{name: "sit-6rd", path: "/interface/sit", iface: "s6rd", base: obj{"name": "s6rd", "local-address": "198.51.100.1"}, cases: []sbCase{
			{field: "prefix-6rd", value: "2001:db8::/32", read: data("prefix"), want: "2001:db8::", back: nil, wantBack: "2002::"},
			{field: "prefix-6rd", value: "2001:db8::/32", read: data("prefixlen"), want: "32", back: nil, wantBack: "16"},
			{field: "relay-prefix-6rd", value: "192.0.2.0/24", read: data("relay_prefix"), want: "192.0.2.0", back: nil, wantBack: ""},
			{field: "relay-prefix-6rd", value: "192.0.2.0/24", read: data("relay_prefixlen"), want: "24", back: nil, wantBack: ""},
		}},
		{name: "loopback", path: "/interface/loopback", iface: "slo", base: obj{"name": "slo"}, cases: []sbCase{
			// Back to the address made from the row's id, which was the control.
			{field: "mac-address", value: "02:00:00:00:00:98", read: link("address"), want: "02:00:00:00:00:98", back: nil},
		}},
	}
}

// T-SET-1 for the link settings A-118 added: each set, read back with ip, bridge or a sysctl,
// and set back, with what the kernel had before as the control.
func TestLinkSettingsSetBack(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	for i := 1; i <= 6; i++ {
		veth(t, b.NS, fmt.Sprintf("sp%d", i), peer, fmt.Sprintf("sq%d", i))
	}
	b.NS.IP("link", "set", "sp4", "address", "02:00:00:00:00:41")
	b.Start()
	cases := 0
	for _, g := range linkSetBackGroups() {
		t.Run(g.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			x := b.Begin()
			if g.extra != nil {
				g.extra(x)
			}
			sel := x.Add(g.path, g.base)
			x.Commit()
			for _, c := range g.cases {
				cases++
				runSetBack(t, b, g.path, sel, g.iface, c)
			}
		})
		b.t, b.NS.t = t, t
	}
	t.Logf("T-SET-1: %d link settings set, read back and set back", cases)
}

func runSetBack(t *testing.T, b *Box, path, sel, iface string, c sbCase) {
	t.Helper()
	target := iface
	if c.on != "" {
		target = c.on
	}
	before := c.read(b, target)
	if c.wantBack != "" && before != c.wantBack {
		t.Errorf("%s: before it's set, the kernel has %q, not the default %q", c.field, before, c.wantBack)
	}
	if before == c.want {
		t.Fatalf("%s: %q is what's there already, so this can't fail", c.field, c.want)
	}
	x := b.Begin()
	x.Set(path, sel, obj{c.field: c.value})
	if c.also != nil {
		x.Set(path, sel, c.also)
	}
	r := x.Commit()
	if got := c.read(b, target); got != c.want {
		t.Errorf("%s=%v: the kernel has %q, not %q\nplan: %+v\ndrift: %+v", c.field, c.value, got, c.want, r.Plan, r.Drift)
	}
	y := b.Begin()
	y.Set(path, sel, obj{c.field: c.back})
	if c.alsoBack != nil {
		y.Set(path, sel, c.alsoBack)
	}
	y.Commit()
	if got := c.read(b, target); got != before {
		t.Errorf("%s set back to %v: the kernel has %q, not %q as before", c.field, c.back, got, before)
	}
}

// MVRP is read back by what it does: the VLAN's join, captured on the far side of its parent.
// GVRP, which Alpine's kernel is built without, is omitted (A-191). An 802.1ad VLAN sends nothing,
// as the kernel only registers 802.1Q ones, which is W-VLAN-MVRP.
func TestMVRPJoins(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "mv1", peer, "mq1")
	b.Start()
	joins := func(want int, setup func()) int {
		t.Helper()
		cap := startCapture(t, peer, "mq1", "ether dst 01:80:c2:00:00:21")
		setup()
		time.Sleep(2 * time.Second)
		n := cap.stop()
		return n
	}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "mv1"})
	sel := x.Add("/interface/vlan", obj{"name": "mvl", "vlan-id": 77, "parent": "mv1"})
	x.Commit()
	// The control: with mvrp off, nothing goes to the MVRP address.
	if n := joins(0, func() {
		y := b.Begin()
		y.Set("/interface/vlan", sel, obj{"comment": "control"})
		y.Commit()
	}); n != 0 {
		t.Errorf("with mvrp off, %d frames went to the MVRP address", n)
	}
	if n := joins(1, func() {
		y := b.Begin()
		y.Set("/interface/vlan", sel, obj{"mvrp": true})
		y.Commit()
	}); n == 0 {
		t.Error("with mvrp on, no join was sent")
	} else {
		t.Logf("mvrp on: %d joins in 2s", n)
	}
	// Off again, and gone, with time for its leave to go out before the next capture starts.
	y := b.Begin()
	y.Set("/interface/vlan", sel, obj{"mvrp": false})
	y.Del("/interface/vlan", sel)
	y.Commit()
	time.Sleep(3 * time.Second)
	if n := joins(0, func() {
		z := b.Begin()
		z.Add("/interface/vlan", obj{"name": "mva", "vlan-id": 78, "parent": "mv1", "protocol": "802.1ad", "mvrp": true})
		z.Commit()
	}); n != 0 {
		t.Errorf("an 802.1ad VLAN sent %d MVRP frames", n)
	}
}

// Port isolation, read from traffic on both families: two isolated ports can't reach each other,
// and each still reaches a port that isn't isolated, which is the positive control.
func TestBridgePortIsolation(t *testing.T) {
	b := newBox(t, "fw")
	hosts := map[string]*NS{}
	for i, n := range []string{"ia", "ib", "ic"} {
		hosts[n] = newNS(t, n)
		veth(t, b.NS, "ip"+n, hosts[n], "eth0")
		hosts[n].IP("addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", "eth0")
		hosts[n].IP("addr", "add", fmt.Sprintf("2001:db8:5::%d/64", i+1), "dev", "eth0", "nodad")
	}
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "isb"})
	sel := map[string]string{}
	for _, n := range []string{"ia", "ib", "ic"} {
		sel[n] = x.Add("/interface/bridge/port", obj{"interface": "ip" + n, "bridge": "isb"})
	}
	x.Commit()
	for _, fam := range []struct{ a, b, c string }{{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, {"2001:db8:5::1", "2001:db8:5::2", "2001:db8:5::3"}} {
		if !hosts["ia"].Ping(fam.b) {
			t.Fatalf("before isolation, %s can't reach %s, so nothing below means anything", fam.a, fam.b)
		}
	}
	y := b.Begin()
	y.Set("/interface/bridge/port", sel["ia"], obj{"isolated": true})
	y.Set("/interface/bridge/port", sel["ib"], obj{"isolated": true})
	y.Commit()
	for _, n := range []string{"ia", "ib"} {
		hosts[n].IP("neigh", "flush", "all")
	}
	for _, fam := range []struct{ a, b, c string }{{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, {"2001:db8:5::1", "2001:db8:5::2", "2001:db8:5::3"}} {
		if hosts["ia"].Ping(fam.b) {
			t.Errorf("isolated %s reached isolated %s", fam.a, fam.b)
		}
		if !hosts["ia"].Ping(fam.c) {
			t.Errorf("isolated %s can't reach %s, which isn't isolated", fam.a, fam.c)
		}
		if !hosts["ib"].Ping(fam.c) {
			t.Errorf("isolated %s can't reach %s, which isn't isolated", fam.b, fam.c)
		}
	}
	z := b.Begin()
	z.Set("/interface/bridge/port", sel["ib"], obj{"isolated": false})
	z.Commit()
	// The entries that failed while isolated go, as above, and neighbour discovery gets a few
	// tries: the full suite once saw a single IPv6 ping lose to a failed entry.
	for _, n := range []string{"ia", "ib"} {
		hosts[n].IP("neigh", "flush", "all")
	}
	for _, fam := range []struct{ a, b string }{{"192.0.2.1", "192.0.2.2"}, {"2001:db8:5::1", "2001:db8:5::2"}} {
		deadline := time.Now().Add(5 * time.Second)
		for !hosts["ia"].Ping(fam.b) {
			if time.Now().After(deadline) {
				t.Errorf("with one end no longer isolated, %s still can't reach %s after 5s", fam.a, fam.b)
				break
			}
		}
	}
}

// The querier, read from what it sends: with snooping and the querier on, IGMP and MLD general
// queries arrive on a port, at the interval set. With the querier off, none do.
func TestBridgeQuerier(t *testing.T) {
	b := newBox(t, "fw")
	host := newNS(t, "host")
	veth(t, b.NS, "qp1", host, "eth0")
	b.Start()
	x := b.Begin()
	sel := x.Add("/interface/bridge", obj{"name": "qbr", "igmp-snooping": true, "query-interval": "1s", "startup-query-interval": "1s", "query-response-interval": "500ms"})
	x.Add("/interface/bridge/port", obj{"interface": "qp1", "bridge": "qbr"})
	x.Commit()
	b.NS.IP("addr", "add", "192.0.2.9/24", "dev", "qbr")
	b.NS.IP("addr", "add", "2001:db8:6::9/64", "dev", "qbr", "nodad")
	count := func() (igmp, mld int) {
		// Queries only, not the host's own reports: IGMP type 0x11, and an ICMPv6 130 behind the
		// hop-by-hop header with its router alert, which an MLD query carries.
		c4 := startCapture(t, host, "eth0", "igmp[0] == 0x11")
		c6 := startCapture(t, host, "eth0", "ip6 and ip6[6] == 0 and ip6[48] == 130")
		time.Sleep(3500 * time.Millisecond)
		return c4.stop(), c6.stop()
	}
	if i, m := count(); i+m != 0 {
		t.Errorf("with the querier off, %d IGMP and %d MLD queries arrived", i, m)
	}
	y := b.Begin()
	y.Set("/interface/bridge", sel, obj{"multicast-querier": true, "querier-uses-bridge-address": true})
	y.Commit()
	i, m := count()
	if i < 2 || m < 2 {
		t.Errorf("with the querier on, at 1s, 3.5s gave %d IGMP and %d MLD queries, not 2 or more of each", i, m)
	}
	t.Logf("querier on: %d IGMP and %d MLD queries in 3.5s", i, m)
}

// counted is a capture that counts the packets it saw. Each starts with its timestamp, and
// tcpdump's -v detail goes on lines that start with a space.
type counted struct{ stop func() int }

func startCapture(t *testing.T, ns *NS, dev, filter string) counted {
	t.Helper()
	stop := capture(t, ns, dev, filter)
	return counted{stop: func() int {
		n := 0
		for _, l := range stop() {
			if l != "" && l[0] >= '0' && l[0] <= '9' {
				n++
			}
		}
		return n
	}}
}
