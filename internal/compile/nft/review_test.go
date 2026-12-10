package nft

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

func rule(rows ...map[string]any) map[string][]map[string]any {
	return map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: rows}
}

func has(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Errorf("no %q in:\n%s", want, text)
	}
}

func hasNot(t *testing.T, text, unwanted string) {
	t.Helper()
	if strings.Contains(text, unwanted) {
		t.Errorf("%q in:\n%s", unwanted, text)
	}
}

// A row with track= is an ordinary row in a pair where that's how things are anyway, not lost.
func TestTrackRowsStayInEitherKindOfPair(t *testing.T) {
	rows := rule(
		map[string]any{"from": "LAN", "to": "WAN", "track": "yes", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "stateful-yes"},
		map[string]any{"from": "WAN", "to": "LAN", "track": "no", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "stateless-no"},
	)
	rows[fw.PolicyPath] = []map[string]any{{"from": "WAN", "to": "LAN", "tracking": "stateless"}, {"from": "LAN", "to": "WAN", "tracking": "stateless", "default-action": "drop"}}
	rows[fw.PolicyPath][1]["tracking"] = "stateful"
	o := compile(t, rows)
	has(t, chain(t, o, "pair_LAN.WAN"), "th dport 443")
	has(t, chain(t, o, "pair_WAN.LAN"), "th dport 80")
}

// A dynamic row with no ports yet matches nothing, and never its whole protocol, and set-ports replaces
// that row's ports, by its own name, however it's nested.
func TestDynamicServiceNeverOpensAWholeProtocol(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "dst-service": []string{"outer"}, "name": "r"})
	rows[fw.ServicePath] = []map[string]any{
		{"name": "dyn", "protocol": []string{"tcp"}, "owner": "addon:x"},
		{"name": "outer", "members": []string{"dyn"}},
	}
	o := compile(t, rows)
	text := chain(t, o, "pair_LAN.WAN")
	hasNot(t, text, "meta l4proto tcp")
	has(t, text, "@svc_outer")
	if s := setOf(o, "svc_outer"); s == nil || len(s.Elements) != 0 {
		t.Errorf("a row with no ports yet has elements: %+v", s)
	}
	o = compile(t, rows, func(in *Input) {
		in.ServicePorts = func(n string) ([]string, bool) {
			if n == "dyn" {
				return []string{"31000"}, true
			}
			return nil, false
		}
	})
	if s := setOf(o, "svc_outer"); s == nil || len(s.Elements) != 1 || !strings.Contains(s.Elements[0], "31000") {
		t.Errorf("set-ports on a nested row: %+v", s)
	}
}

func TestICMPNegationStaysNegated(t *testing.T) {
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "family": "ipv4", "icmp-type": []string{"!8"}, "action": "drop", "name": "r"}))
	has(t, chain(t, o, "pair_LAN.WAN"), "icmp type != 8")
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "icmp-type": []string{"!nd-neighbor-solicit"}, "action": "drop", "name": "r"}))
	// On IPv4 no type is that one, so every ICMP type matches.
	has(t, chain(t, o, "pair_LAN.WAN"), "meta l4proto icmp")
}

// A service list's items are alternatives, each direction matched against its own port (A-115).
func TestServiceItemsAreAlternatives(t *testing.T) {
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "dst-service": []string{"https", "http"}, "src-port": []string{"!8444"}, "protocol": []string{"tcp"}, "name": "r"}))
	text := chain(t, o, "pair_LAN.WAN")
	has(t, text, "meta l4proto . th dport @svc_https")
	has(t, text, "meta l4proto . th dport @svc_http ")
	has(t, text, "th sport != 8444")
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "@svc_https") && strings.Contains(l, "@svc_http ") {
			t.Errorf("two services on one line, so both have to hold: %s", l)
		}
	}
	o = compile(t, rule(map[string]any{"from": "WAN", "to": "LAN", "src-service": []string{"dns"}, "name": "r"}))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "meta l4proto . th sport @svc_dns")
	hasNot(t, text, "th dport @svc_dns")
	// One set serves both directions.
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "dst-service": []string{"dns"}, "src-service": []string{"dns"}, "name": "r"}))
	has(t, chain(t, o, "pair_LAN.WAN"), "meta l4proto . th dport @svc_dns meta l4proto . th sport @svc_dns")
	// A mirror swaps them.
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "dst-service": []string{"dns"}, "both-directions": true, "name": "r"}))
	has(t, chain(t, o, "pair_WAN.LAN"), "meta l4proto . th sport @svc_dns")
}

// One protocol of the other family narrows a list, and doesn't lose the family.
func TestOneProtocolDoesntLoseAFamily(t *testing.T) {
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "ipv6-icmp"}, "action": "drop", "name": "r"}))
	text := chain(t, o, "pair_LAN.WAN")
	has(t, text, "meta nfproto ipv4 meta l4proto tcp")
	has(t, text, "meta nfproto ipv6 meta l4proto { tcp, ipv6-icmp }")
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"!ipv6-icmp"}, "action": "drop", "name": "r"}))
	has(t, chain(t, o, "pair_LAN.WAN"), "meta nfproto ipv4")
	has(t, chain(t, o, "pair_LAN.WAN"), "meta l4proto != ipv6-icmp")
}

// A negated address of the other family: a deny applies to this family, anything else stays narrow.
func TestNegatedAddressOfTheOtherFamily(t *testing.T) {
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "src-address": []string{"!192.0.2.1"}, "action": "drop", "name": "r"}))
	text := chain(t, o, "pair_LAN.WAN")
	has(t, text, "ip saddr != 192.0.2.1")
	has(t, text, "meta nfproto ipv6")
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "src-address": []string{"!192.0.2.1"}, "name": "r"}))
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "meta nfproto ipv6")
	// A positive address of the other family still narrows, with a negative of this one beside it.
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "src-address": []string{"192.0.2.1", "!2001:db8::1"}, "action": "drop", "name": "r"}))
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "2001:db8::1")
}

// With part of an alias missing, a negated accept can't know what it's letting through.
func TestNegatedAliasMissingData(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "src-alias": "!x", "name": "r"})
	rows[fw.AliasPath] = []map[string]any{{"name": "x", "type": "host"}}
	for name, st := range map[string]AliasState{"partial": {Unavailable: true, Partial: true}, "none": {Unavailable: true}, "disabled": {Disabled: true}} {
		o := compile(t, rows, func(in *Input) { in.Alias = func(string) AliasState { return st } })
		if text := chain(t, o, "pair_LAN.WAN"); strings.Contains(text, "accept comment \"rule:") {
			t.Errorf("%s: a negated accept is still there:\n%s", name, text)
		}
		if len(o.Notes) == 0 {
			t.Errorf("%s: nothing says why it's gone", name)
		}
	}
}

// A companion is for its own rule's traffic, and what it can't limit it doesn't accept.
func TestCompanionIsOneRulesTraffic(t *testing.T) {
	rows := rule()
	rows[fw.NATPath] = []map[string]any{{"family": "ipv4", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080"},
		"src-address": []string{"203.0.113.9"}, "dst-address": []string{"198.51.100.1"}, "to-addresses": "192.0.2.5", "to-ports": "80", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN", "name": "web"}}
	text := chain(t, compile(t, rows), "pair_WAN.LAN")
	for _, want := range []string{"ct original proto-dst 8080", "meta l4proto tcp", "ip saddr 203.0.113.9", "ct original ip daddr 198.51.100.1", `iifname "wan0"`, "ip daddr 192.0.2.5"} {
		has(t, text, want)
	}
	// A source limit of the other family means nothing here, and it isn't dropped from the match.
	rows[fw.NATPath][0]["src-address"] = []string{"2001:db8::1"}
	o := compile(t, rows)
	hasNot(t, chain(t, o, "pair_WAN.LAN"), "implicit:dnat-companion")
	hasNot(t, chain(t, o, "pair_WAN.LAN"), "_companion")
	if len(o.Notes) == 0 {
		t.Error("a companion left out says so")
	}
}

// An IPv6 target that's a range keeps its port.
func TestIPv6RangeTargetKeepsItsPort(t *testing.T) {
	rows := rule()
	rows[fw.NATPath] = []map[string]any{
		{"family": "ipv6", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "to-addresses": "2001:db8::1-2001:db8::9", "to-ports": "443", "name": "a"},
		{"family": "ipv6", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8081"}, "to-addresses": "2001:db8:1::/126", "to-ports": "443", "name": "b"},
	}
	text := chain(t, compile(t, rows), "nat_pre")
	has(t, text, "[2001:db8::1]-[2001:db8::9]:443")
	has(t, text, "[2001:db8:1::]-[2001:db8:1::3]:443")
}

// A flow in the flowtable skips what's after it, so offload is only for what the established row passes.
func TestOffloadOnlyWithTheEstablishedRow(t *testing.T) {
	rows := rule()
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "offload": true, "implicit-established": false}}
	withFT := func(in *Input) { in.Offload = []string{"lan0", "wan0"} }
	rows[fw.SetPath] = []map[string]any{{"flow-offload": "software"}}
	o := compile(t, rows, withFT)
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "flow add @ft")
	rows[fw.PolicyPath][0]["implicit-established"] = true
	has(t, chain(t, compile(t, rows, withFT), "pair_LAN.WAN"), "flow add @ft")
}

// What a rule adds to has a size, and a full set can't stop the verdict.
func TestAddToAliasIsBounded(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "add-src-to-alias": "seen", "action": "drop", "family": "ipv6", "name": "r"})
	rows[fw.AliasPath] = []map[string]any{{"name": "seen", "type": "host"}}
	o := compile(t, rows)
	s := setOf(o, "ld_seen_v6")
	if s == nil || !strings.Contains(s.Decl(), "size 65536") {
		t.Fatalf("no limit: %+v", s)
	}
	for _, l := range strings.Split(chain(t, o, "pair_LAN.WAN"), "\n") {
		if strings.Contains(l, "add @ld_seen") && strings.Contains(l, " drop") {
			t.Errorf("the verdict depends on there being room: %s", l)
		}
	}
}

// Two interfaces whose names differ only by a dot and a dash stay two.
func TestSimilarInterfaceNamesStayApart(t *testing.T) {
	o := compile(t, rule(
		map[string]any{"from": "LAN", "to": "WAN", "dst-interface": "wan.1", "name": "a"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-interface": "wan-1", "name": "b"},
	))
	if setOf(o, "d_wan.1_v4") == nil || setOf(o, "d_wan-1_v4") == nil {
		t.Error("they share a set")
	}
	rows := rule()
	pins := func(in *Input) {
		in.Return = []ReturnPin{{Iface: "wan.1", Slot: 1, Route: 0x1000}, {Iface: "wan-1", Slot: 2, Route: 0x2000}}
	}
	o = compile(t, rows, pins)
	if o.Chain("to_wan.1") == nil || o.Chain("to_wan-1") == nil {
		t.Error("they share a chain, so replies for one go by the other's table")
	}
}

// A row that stops the chain can't stop the return path, in either chain it runs in.
func TestAStoppingRowDoesntStopTheReturnPath(t *testing.T) {
	rows := rule()
	rows[fw.ManglePath] = []map[string]any{
		{"chain": "prerouting", "action": "restore-mark", "passthrough": false},
		{"chain": "output", "action": "restore-mark", "passthrough": false},
	}
	pins := func(in *Input) { in.Return = []ReturnPin{{Iface: "wan0", Slot: 1, Route: 0x1000}} }
	o := compile(t, rows, pins)
	for chainName, sub := range map[string]string{"mangle_pre": "mangle_pre_rows", "mangle_out": "mangle_out_rows"} {
		has(t, chain(t, o, chainName), "jump "+sub)
		has(t, chain(t, o, chainName), "vmap")
		has(t, chain(t, o, sub), "return")
		hasNot(t, chain(t, o, sub), "accept")
	}
	// With nothing to protect, or nothing that stops, it stays as it was.
	o = compile(t, rows)
	has(t, chain(t, o, "mangle_pre"), "accept")
	if o.Chain("mangle_pre_rows") != nil {
		t.Error("a chain of its own with no return path")
	}
}

// With its own limit, a rule's record and verdict are the one decision.
func TestALimitedRowsRecordIsItsVerdict(t *testing.T) {
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "limit": "10/second", "name": "r"}))
	for _, r := range o.Chain("pair_LAN.WAN").Rules {
		if strings.HasPrefix(r.Tag, "rule:") && strings.HasSuffix(r.Tag, ":record") {
			t.Errorf("a record on its own line: %s", r.Text)
		}
	}
	text := chain(t, o, "pair_LAN.WAN")
	has(t, text, "ct state new")
	has(t, text, "ct state != new")
}

// An accepted connection's record logs its first packet only. ct state new holds for every packet
// until a reply comes, so one-way UDP sent each packet to the connection log: the throughput
// baseline saw small-packet forwarding fall from about 640 to 260 kpps, and the reader write each
// such flow again, as a lost event, every few seconds. The control is the same config with the
// connection log off, which has no record rows at all.
func TestARecordLogsOnlyTheFirstPacket(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"514"}, "name": "syslog"})
	rows[fw.ZonePath] = append(rows[fw.ZonePath], map[string]any{"name": "MGMT", "interfaces": []string{"eth0"}, "management": []string{"ssh"}})
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "default-action": "accept"}}
	rows[fw.NATPath] = []map[string]any{{"family": "ipv4", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"udp"}, "dst-port": []string{"5060"},
		"to-addresses": "192.0.2.5", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN", "name": "sip"}}
	records := func(o *Output) map[string]string {
		got := map[string]string{}
		for _, c := range o.Chains {
			for _, r := range c.Rules {
				// A NAT chain sees a connection's first packet only, and a limited row's record is its verdict
				if !strings.Contains(r.Text, fmt.Sprintf("log group %d ", LogGroup)) || strings.Contains(r.Text, "limit rate") || strings.HasPrefix(r.Tag, "nat:") {
					continue
				}
				got[r.Tag] = r.Text
			}
		}
		return got
	}
	got := records(compile(t, rows))
	kinds := map[string]bool{}
	for tag, text := range got {
		for _, k := range []string{":record", "default-record", "management-log", "dnat-companion-record"} {
			if strings.HasSuffix(tag, k) {
				kinds[k] = true
			}
		}
		if !strings.Contains(text, "ct state new ct status ! confirmed") {
			t.Errorf("%s logs every packet with no reply yet, not only the first: %s", tag, text)
		}
	}
	for _, k := range []string{":record", "default-record", "management-log", "dnat-companion-record"} {
		if !kinds[k] {
			t.Errorf("no %s row was compiled, so it wasn't checked: %v", k, got)
		}
	}
	rows[fw.SetPath] = []map[string]any{{"connection-log": false}}
	if off := records(compile(t, rows)); len(off) != 0 {
		t.Errorf("records with the connection log off: %v", off)
	}
}

func TestCommonBits(t *testing.T) {
	for s, want := range map[string]int{"192.0.2.0/24": 24, "192.0.2.1": 32, "0.0.0.0-255.255.255.255": 0, "2001:db8::/32": 32, "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": 0, "10.0.0.0-10.0.1.255": 23} {
		r, ok := ParseRange(s)
		if !ok {
			t.Fatal(s)
		}
		if got := r.CommonBits(); got != want {
			t.Errorf("%s: %d", s, got)
		}
	}
}

func setOf(o *Output, name string) *Set {
	for i := range o.Sets {
		if o.Sets[i].Name == name {
			return &o.Sets[i]
		}
	}
	return nil
}

// First match holds for track= (A-93): what's above runs first for its traffic, with all it does.
func TestRowsAboveATrackRow(t *testing.T) {
	rows := rule(
		map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"443"}, "protocol": []string{"tcp"}, "action": "drop", "add-src-to-alias": "seen", "log": true, "name": "d"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"444"}, "protocol": []string{"tcp"}, "action": "reject", "name": "r"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"445"}, "protocol": []string{"tcp"}, "name": "a"},
		map[string]any{"from": "LAN", "to": "WAN", "connection-state": []string{"new"}, "action": "drop", "name": "c"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"443", "445"}, "protocol": []string{"tcp"}, "track": "no", "name": "n"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"446"}, "protocol": []string{"tcp"}, "action": "drop", "name": "below"},
	)
	rows[fw.AliasPath] = []map[string]any{{"name": "seen", "type": "host"}}
	o := compile(t, rows)
	text := chain(t, o, "pair_LAN.WAN")
	section := text[:strings.Index(text, "implicit:untracked-log")]
	for _, want := range []string{"ct state untracked meta l4proto tcp th dport 443", "add @ld_seen_v", "log", "ct state untracked meta l4proto tcp th dport 444", "reject", "jump tk_"} {
		has(t, section, want)
	}
	hasNot(t, section, "th dport 446")
	hasNot(t, section, "ct state new ct state untracked")
	if d, n := strings.Index(section, "th dport 443 "), strings.Index(section, "th dport { 443, 445 }"); d < 0 || n < 0 || d > n {
		t.Errorf("the rows are out of order:\n%s", section)
	}
	// With no track= row, nothing's copied.
	o = compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "dst-port": []string{"443"}, "protocol": []string{"tcp"}, "action": "drop", "name": "d"}))
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "ahead-of-track")
}

// An L2TP session's flows are never offloaded: through the software flowtable they lost most of
// their packets, all of them on IPv6, and skipped the session's shaper (scaling round 2, part C).
// The control is the same pair with no L2TP client, whose offload line has no such condition.
func TestL2TPFlowsStayOffTheFlowtable(t *testing.T) {
	rows := rule()
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "offload": true}}
	rows[fw.SetPath] = []map[string]any{{"flow-offload": "software"}}
	withFT := func(in *Input) { in.Offload = []string{"lan0", "wan0"} }
	text := chain(t, compile(t, rows, withFT), "pair_LAN.WAN")
	has(t, text, "flow add @ft")
	hasNot(t, text, "l2tp0")
	rows["/interface/l2tp-client"] = []map[string]any{{"name": "l2tp0", "connect-to": "198.51.100.130", "user": "u"}}
	text = chain(t, compile(t, rows, withFT), "pair_LAN.WAN")
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "flow add @ft") && !(strings.Contains(l, `iifname != { "l2tp0" }`) && strings.Contains(l, `oifname != { "l2tp0" }`)) {
			t.Errorf("an offload line that would take an L2TP session's flow: %s", l)
		}
	}
	has(t, text, "flow add @ft")
}

// A-1751, the WAN guard. After NAT, a packet leaving by one WAN with a source that belongs to another
// is dropped and counted under the other's name: its addresses, routed and delegated prefixes, both
// families, with an address inside its own routed prefix folded into it, as an nft set takes no
// overlapping intervals. The controls: one WAN alone has no guard, and nothing is said for a WAN that
// owns nothing.
func TestWANGuardDropsAnotherWANsSource(t *testing.T) {
	rows := rule()
	pins := func(in *Input) {
		in.Return = []ReturnPin{
			{Iface: "wan1", Slot: 1, Route: 0x1000, Owns: []netip.Prefix{netip.MustParsePrefix("198.51.100.17/32"), netip.MustParsePrefix("2001:db8:1001::/64"), netip.MustParsePrefix("2001:db8:1001::1/128"), netip.MustParsePrefix("2001:db8:a1::1/128")}},
			{Iface: "wan2", Slot: 2, Route: 0x2000, Owns: []netip.Prefix{netip.MustParsePrefix("198.51.100.33/32"), netip.MustParsePrefix("2001:db8:a2::1/128"), netip.MustParsePrefix("2001:db8:d00::/56")}},
			{Iface: "wan3", Slot: 3, Route: 0x3000},
		}
	}
	o := compile(t, rows, pins)
	g := chain(t, o, "wan_guard")
	has(t, g, `oifname { "wan2", "wan3" } ip saddr { 198.51.100.17/32 } counter name "wan_guard_wan1" drop`)
	has(t, g, `oifname { "wan2", "wan3" } ip6 saddr { 2001:db8:1001::/64, 2001:db8:a1::1/128 } counter name "wan_guard_wan1" drop`)
	has(t, g, `oifname { "wan1", "wan3" } ip6 saddr { 2001:db8:a2::1/128, 2001:db8:d00::/56 } counter name "wan_guard_wan2" drop`)
	hasNot(t, g, "wan_guard_wan3")
	if !strings.Contains(o.Text(), "hook postrouting priority 101") {
		t.Error("the guard isn't after NAT")
	}
	o = compile(t, rows, func(in *Input) {
		in.Return = []ReturnPin{{Iface: "wan1", Slot: 1, Route: 0x1000, Owns: []netip.Prefix{netip.MustParsePrefix("198.51.100.17/32")}}}
	})
	if o.Chain("wan_guard") != nil {
		t.Error("one WAN alone has a guard")
	}
}

// A-2104: each line that offloads a flow, in either direction, has the lines recording its interfaces
// just above it, one per family into that family's set, on lines of their own so a full set can't stop
// the offload. The sets are declared with their key, their size and no timeout (a record goes with its
// connection). The control: with no flowtable there are neither the lines nor the sets.
func TestOffloadRecordsItsInterfaces(t *testing.T) {
	rows := rule()
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "offload": true}, {"from": "WAN", "to": "LAN", "offload": true}}
	rows[fw.SetPath] = []map[string]any{{"flow-offload": "software"}}
	withFT := func(in *Input) { in.Offload = []string{"lan0", "wan0"} }
	o := compile(t, rows, withFT)
	rec4 := "meta nfproto ipv4 add @offrec_v4 { ct id . ct original ip saddr . meta iif . meta oif ct count over 0 }"
	rec6 := "meta nfproto ipv6 add @offrec_v6 { ct id . ct original ip6 saddr . meta iif . meta oif ct count over 0 }"
	lines := strings.Split(chain(t, o, "pair_LAN.WAN"), "\n")
	flows := 0
	for i, l := range lines {
		if !strings.Contains(l, "flow add @ft") {
			continue
		}
		flows++
		if i < 2 || !strings.Contains(lines[i-2], rec4) || !strings.Contains(lines[i-1], rec6) || strings.Contains(lines[i-1], "flow add") {
			t.Errorf("the offload line %q hasn't both families' records above it:\n%s", l, strings.Join(lines, "\n"))
		}
		// The record has the offload line's own matches, so it records only what is offloaded.
		match := strings.TrimSpace(strings.SplitN(l, "flow add", 2)[0])
		if !strings.HasPrefix(lines[i-2], match+" meta nfproto ipv4") {
			t.Errorf("the record line %q doesn't have the offload line's matches %q", lines[i-2], match)
		}
	}
	if flows != 2 {
		t.Errorf("want an offload line for each direction, got %d", flows)
	}
	for _, c := range []struct{ name, key string }{{"offrec_v4", "typeof ct id . ct original ip saddr . meta iif . meta oif;"}, {"offrec_v6", "typeof ct id . ct original ip6 saddr . meta iif . meta oif;"}} {
		s := setOf(o, c.name)
		if s == nil {
			t.Errorf("no set %s", c.name)
			continue
		}
		if d := s.Decl(); !strings.HasPrefix(d, c.key) || !strings.Contains(d, "flags dynamic;") || !strings.Contains(d, "size 65536;") || strings.Contains(d, "timeout") {
			t.Errorf("%s is declared %q", c.name, d)
		}
	}
	none := compile(t, rows)
	hasNot(t, chain(t, none, "pair_LAN.WAN"), "@offrec_")
	if setOf(none, "offrec_v4") != nil || setOf(none, "offrec_v6") != nil {
		t.Errorf("the record sets are declared with no flowtable")
	}
}
