package nft

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-336: an addon's uid reaches only what it was granted, and its chain comes first in output, so
// nothing the operator writes for self -> zone reaches it first. Read from the text the kernel is
// given; the lab's T-SANDBOX-5 proves the packets on both families.
func TestAddonChains(t *testing.T) {
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {{"from": "self", "to": "WAN", "action": "accept"}}},
		func(in *Input) {
			in.Addons = []AddonNet{
				{Name: "vpn", UID: 3001, Outbound: []string{"tcp/443", "udp/any"}, Zones: []string{"WAN", "GONE"}, Ping: true},
				{Name: "pmap", UID: 3002, Listen: []string{"udp/5351", "tcp/49152"}, ListenZones: []string{"LAN"}},
			}
		})
	out := chain(t, o, "output")
	first := strings.SplitN(out, "\n", 3)
	if !strings.HasPrefix(first[0], "meta skuid 3002 jump addon_pmap") || !strings.HasPrefix(first[1], "meta skuid 3001 jump addon_vpn") {
		t.Fatalf("the addons' jumps aren't first in output:\n%s", out)
	}
	vpn := chain(t, o, "addon_vpn")
	// What an addon starts is marked self -> WAN as the pair's own record-zones marks it, so the
	// replies match pair_WAN.self's established rules (the lab: every reply was dropped there). The
	// mark is read from the pair's own chains, both ways.
	selfWAN, wanSelf := chain(t, o, PairChain(fw.Pair{From: "self", To: "WAN"})), chain(t, o, PairChain(fw.Pair{From: "WAN", To: "self"}))
	mark := ""
	for _, l := range strings.Split(selfWAN, "\n") {
		if rest, ok := strings.CutPrefix(l, "ct state new "); ok && strings.HasPrefix(rest, "ct mark set ") {
			mark = rest
			if i := strings.Index(mark, " comment"); i >= 0 {
				mark = mark[:i]
			}
		}
	}
	if mark == "" {
		t.Fatalf("no record-zones in pair_self.WAN:\n%s", selfWAN)
	}
	value := mark[strings.LastIndex(mark, "| ")+2:]
	if !strings.Contains(wanSelf, "ct direction reply ct state established,related ct mark & 0x00fff000 == "+value) {
		t.Fatalf("record-zones %q, and pair_WAN.self:\n%s", mark, wanSelf)
	}
	for _, want := range []string{
		"ct state established,related accept",
		"fib daddr type local meta l4proto { tcp, udp } th dport 53 accept",
		`fib daddr type local counter name "addon_vpn.deny" drop`,
		"oifname @z_WAN tcp dport 443 " + mark + " accept",
		"oifname @z_WAN meta l4proto udp " + mark + " accept",
		"oifname @z_WAN icmp type echo-request " + mark + " accept",
		"oifname @z_WAN icmpv6 type echo-request " + mark + " accept",
	} {
		if !strings.Contains(vpn, want) {
			t.Errorf("addon_vpn lacks %q:\n%s", want, vpn)
		}
	}
	lines := strings.Split(strings.TrimSpace(vpn), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, `counter name "addon_vpn.deny" drop`) {
		t.Errorf("addon_vpn doesn't end in a drop: %q", last)
	}
	if strings.Contains(vpn, "LAN") || strings.Contains(vpn, "GONE") {
		t.Errorf("addon_vpn reaches a zone it wasn't granted, or one that doesn't exist:\n%s", vpn)
	}
	pmap := chain(t, o, "addon_pmap")
	if strings.Contains(pmap, "oifname @z_WAN") || !strings.Contains(pmap, "oifname @z_LAN udp sport 5351 ct mark set ") {
		t.Errorf("addon_pmap, granted no outbound zones, may only answer and announce on its own ports to LAN:\n%s", pmap)
	}
	// The listen grant is the zone's own row to self, not a line in input: LAN alone.
	in := chain(t, o, "input")
	if strings.Contains(in, "5351") || strings.Contains(in, "49152") {
		t.Errorf("a listen port is in input, ahead of the zone's pair:\n%s", in)
	}
	lan, wan := chain(t, o, PairChain(fw.Pair{From: "LAN", To: "self"})), chain(t, o, PairChain(fw.Pair{From: "WAN", To: "self"}))
	if !strings.Contains(lan, "ct state new udp dport 5351 ") || !strings.Contains(lan, "ct state new tcp dport 49152 ") || strings.Contains(wan, "5351") {
		t.Errorf("listen ports, from LAN alone:\n%s\n%s", lan, wan)
	}
	// owner-user=addon:<name> names the addon's uid; an addon that isn't installed matches nothing.
	ou := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {
		{"from": "self", "to": "WAN", "action": "accept", "owner-user": "addon:vpn", "comment": "named"},
		{"from": "self", "to": "WAN", "action": "accept", "owner-user": "addon:ghost", "comment": "ghost"}}},
		func(in *Input) { in.Addons = []AddonNet{{Name: "vpn", UID: 3001}} })
	pair := chain(t, ou, "pair_self.WAN")
	// Two lines a packet meets: the record and the accept (in the rule's own chain, A-767).
	n := func(s string) int { return strings.Count(pair, s) }
	if n("meta skuid 3001 ") != 2 || n("meta skuid") != 2 {
		t.Errorf("owner-user=addon: rows:\n%s", pair)
	}
	// The control: with no addons, output has none of this.
	plain := compile(t, map[string][]map[string]any{fw.ZonePath: zones()})
	if strings.Contains(chain(t, plain, "output"), "jump addon_") {
		t.Error("a box with no addons has addon lines")
	}
}

// A-781: outbound-interfaces holds everything the addon sends off the box to the listed
// interfaces, by one counted drop ahead of the established accept, so a connection whose route
// moved is held too; replies to what it serves, its announcements and the box itself are not its
// business. The control: the same addon with the list empty has no such line, and its chain is
// as it was before the setting existed.
func TestAddonOutboundInterfaces(t *testing.T) {
	addon := func(ifs ...string) func(*Input) {
		return func(in *Input) {
			in.Addons = []AddonNet{{Name: "vpn", UID: 3001, Outbound: []string{"udp/any"}, Zones: []string{"WAN"}, Ping: true,
				Listen: []string{"udp/5351"}, ListenZones: []string{"LAN"}, Interfaces: ifs}}
		}
	}
	rows := map[string][]map[string]any{fw.ZonePath: zones()}
	lines := func(o *Output) []string { return strings.Split(strings.TrimSpace(chain(t, o, "addon_vpn")), "\n") }
	index := func(ls []string, prefix string) int {
		for i, l := range ls {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		return -1
	}
	listed := compile(t, rows, addon("wan1", "wg0"))
	ls := lines(listed)
	drop := index(ls, `fib daddr type != local oifname != { "wan1", "wg0" } counter name "addon_vpn.iface" drop`)
	reply := index(ls, "ct state established,related ct direction reply accept")
	announce := index(ls, "oifname @z_LAN udp sport 5351 ")
	est := index(ls, "ct state established,related accept")
	out := index(ls, "oifname @z_WAN meta l4proto udp ")
	ping6 := index(ls, "oifname @z_WAN icmpv6 type echo-request ")
	if drop < 0 || reply < 0 || announce < 0 || est < 0 || out < 0 || ping6 < 0 {
		t.Fatalf("addon_vpn with outbound-interfaces lacks a line (drop %d, reply %d, announce %d, established %d, outbound %d, ping6 %d):\n%s",
			drop, reply, announce, est, out, ping6, strings.Join(ls, "\n"))
	}
	if !(reply < drop && announce < drop && drop < est && est < out) {
		t.Errorf("the interface drop must come after replies and announcements and before every other accept:\n%s", strings.Join(ls, "\n"))
	}
	if !slices.Contains(listed.Counters, AddonIfaceCounter("vpn")) {
		t.Errorf("the interface drop's counter isn't made: %v", listed.Counters)
	}
	if strings.Count(chain(t, listed, "addon_vpn"), "udp sport 5351") != 1 {
		t.Errorf("an announcement line twice:\n%s", strings.Join(ls, "\n"))
	}
	// The control: the list empty.
	plain := compile(t, rows, addon())
	pl := lines(plain)
	if strings.Contains(chain(t, plain, "addon_vpn"), "oifname !=") || strings.Contains(chain(t, plain, "addon_vpn"), "direction reply") ||
		!strings.HasPrefix(pl[0], "ct state established,related accept") || slices.Contains(plain.Counters, AddonIfaceCounter("vpn")) {
		t.Errorf("with outbound-interfaces empty, the chain changed:\n%s", strings.Join(pl, "\n"))
	}
	if len(pl) != len(ls)-2 {
		t.Errorf("the list should add two lines, the reply accept and the drop: %d and %d", len(pl), len(ls))
	}
}

// An addon's listen grant is a row of the zone's pair to self, after the operator's rows and
// the pair's implicit drops, so a deny of one host still drops it on the addon's port, an invalid
// packet to the port is dropped, and the connection is recorded in the zone. Read from the text,
// both families; the lab's fw_addon_listen proves the packets. The controls: another source reaches the
// port (the grant is there), and a box with no grant has no such line.
func TestAddonListenInPair(t *testing.T) {
	rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {
		{"from": "LAN", "to": "self", "action": "drop", "src-address": []any{"192.0.2.66"}, "comment": "quarantine4"},
		{"from": "LAN", "to": "self", "action": "drop", "src-address": []any{"2001:db8::66"}, "comment": "quarantine6"},
	}}
	o := compile(t, rows, func(in *Input) {
		in.Addons = []AddonNet{{Name: "pmap", UID: 3002, Listen: []string{"udp/5351"}, ListenZones: []string{"LAN"}}}
	})
	pair := strings.Split(strings.TrimSpace(chain(t, o, "pair_LAN.self")), "\n")
	find := func(sub string) int {
		for i, l := range pair {
			if strings.Contains(l, sub) {
				return i
			}
		}
		return -1
	}
	grant, invalid, record := find("ct state new udp dport 5351 "), find("ct state invalid "), find("ct state new ct mark set")
	deny4, deny6, def := find("192.0.2.66"), find("2001:db8::66"), len(pair)-1
	if grant < 0 || invalid < 0 || record < 0 || deny4 < 0 || deny6 < 0 {
		t.Fatalf("pair_LAN.self lacks a line (grant %d, invalid %d, record %d, deny4 %d, deny6 %d):\n%s", grant, invalid, record, deny4, deny6, strings.Join(pair, "\n"))
	}
	if !(invalid < grant && record < grant && deny4 < grant && deny6 < grant && grant < def) {
		t.Errorf("the grant must follow the invalid drop, the zone record and the operator's denies, and precede the default:\n%s", strings.Join(pair, "\n"))
	}
	if strings.Contains(chain(t, o, "input"), "5351") {
		t.Errorf("input still holds the grant:\n%s", chain(t, o, "input"))
	}
	if strings.Contains(chain(t, o, "pair_WAN.self"), "5351") {
		t.Error("the WAN's pair holds the LAN's grant")
	}
	// A pair that doesn't track has no connection state to match.
	sl := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.PolicyPath: {{"from": "LAN", "to": "self", "tracking": "stateless"}}}, func(in *Input) {
		in.Addons = []AddonNet{{Name: "pmap", UID: 3002, Listen: []string{"udp/5351"}, ListenZones: []string{"LAN"}}}
	})
	if c := chain(t, sl, "pair_LAN.self"); !strings.Contains(c, "udp dport 5351 counter") || strings.Contains(c, "ct state new udp dport 5351") {
		t.Errorf("a stateless pair's grant:\n%s", c)
	}
	// The control: no grant, no line.
	none := compile(t, rows)
	if strings.Contains(chain(t, none, "pair_LAN.self"), "5351") {
		t.Error("a box with no addon has a listen line")
	}
}

// A-3043: each helper user with no network work has an output chain that drops what it sends, loopback
// included, ahead of the loopback accept and the zone dispatch; the web side's lets what answers an
// open connection go on. Read from the text; the net test shows the packets on both families. The
// control: a user that isn't a helper's has no jump.
func TestHelperUsersHaveADenyAllOutputChain(t *testing.T) {
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: {{"from": "self", "to": "WAN", "action": "accept"}}})
	out := chain(t, o, "output")
	lo := strings.Index(out, `oifname "lo" accept`)
	for _, h := range HelperUsers {
		jump := fmt.Sprintf("meta skuid %d jump %s", h.UID, HelperChain(h.Name))
		i := strings.Index(out, jump)
		if i < 0 || lo >= 0 && i > lo {
			t.Errorf("no jump for %s before loopback in:\n%s", h.Name, out)
		}
		body := chain(t, o, HelperChain(h.Name))
		if !strings.HasSuffix(strings.TrimSpace(strings.SplitN(body, " comment", 2)[0]), "return") && h.Replies {
			t.Errorf("%s's chain should let replies go on:\n%s", h.Name, body)
		}
		if !strings.Contains(body, `counter name "`+HelperCounter(h.Name)+`" drop`) {
			t.Errorf("%s's chain has no counted drop:\n%s", h.Name, body)
		}
		if !h.Replies && strings.Contains(body, "established") {
			t.Errorf("%s's chain lets something out:\n%s", h.Name, body)
		}
	}
	// A-3055: the login helper's user (950) is one of them.
	has(t, out, "meta skuid 950 jump helper_login")
	// So is the pairing account (107), which needs its unix socket and USB only.
	has(t, out, "meta skuid 107 jump helper_pairing")
	hasNot(t, out, "meta skuid 3999 jump")
	hasNot(t, out, "meta skuid 994 jump") // the updater keeps its own rules
	hasNot(t, out, "meta skuid 990 jump") // logd sends to collectors
}

// A-3446: an addon's outbound-interfaces row names each interface's virtual-MAC macvlans too, on
// both families, as every other row that names an interface does. The control: without use-vmac the row is as
// before, byte for byte.
func TestAddonOutboundInterfacesTakeTheMacvlans(t *testing.T) {
	addon := func(in *Input) {
		in.Addons = []AddonNet{{Name: "vpn", UID: 3001, Outbound: []string{"udp/any"}, Zones: []string{"WAN"}, Interfaces: []string{"lan0", "wg0"}}}
	}
	plain := compile(t, haRows(nil, nil, nil), addon)
	if !strings.Contains(chain(t, plain, "addon_vpn"), `oifname != { "lan0", "wg0" } counter`) {
		t.Errorf("control: the row changed with no virtual MAC:\n%s", chain(t, plain, "addon_vpn"))
	}
	for _, c := range []struct {
		what         string
		v4, v6       map[string]any
		want, absent string
	}{
		{"IPv4 instance", map[string]any{"use-vmac": true}, nil, `{ "lan0", "fwv1-4", "wg0" }`, "fwv1-6"},
		{"IPv6 instance", nil, map[string]any{"use-vmac": true}, `{ "lan0", "fwv1-6", "wg0" }`, "fwv1-4"},
		{"both", map[string]any{"use-vmac": true}, map[string]any{"use-vmac": true}, `{ "lan0", "fwv1-4", "fwv1-6", "wg0" }`, ""},
	} {
		o := compile(t, haRows(nil, c.v4, c.v6), addon)
		ch := chain(t, o, "addon_vpn")
		if !strings.Contains(ch, "oifname != "+c.want+" counter") {
			t.Errorf("%s: the row does not name the macvlans:\n%s", c.what, ch)
		}
		if c.absent != "" && strings.Contains(ch, c.absent) {
			t.Errorf("%s: %s is in the row", c.what, c.absent)
		}
	}
}
