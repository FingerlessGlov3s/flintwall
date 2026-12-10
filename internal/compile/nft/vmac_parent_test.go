package nft

import (
	"net/netip"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-3173, A-3174: with use-vmac the hosts' traffic arrives on the macvlan, so every row
// written for the parent by name must take the macvlans too. The expected lines are written from the
// decision, not read from the compiler. The control is the same config without use-vmac, which must
// give the lines of before exactly: a box that doesn't use the virtual MAC sees no change.
func vmacParentRows(vmac bool) map[string][]map[string]any {
	rows := haRows(nil, map[string]any{"use-vmac": vmac}, map[string]any{"use-vmac": vmac})
	rows["/system/ha/vrrp"] = append(rows["/system/ha/vrrp"], map[string]any{"name": "wan4", "interface": "wan0", "virtual-router-id": 2,
		"virtual-address": []string{"198.51.100.1/24"}, "use-vmac": vmac})
	rows["/ip/address"] = append(rows["/ip/address"], map[string]any{"interface": "wan0", "address": "198.51.100.2/24"})
	rows[fw.ZonePath] = []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}, "rpf": "strict"}, {"name": "WAN", "interfaces": []string{"wan0", "wan1"}}}
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "default-action": "accept"}}
	rows[fw.RulePath] = []map[string]any{
		{"name": "drop-by-parent", "from": "LAN", "to": "WAN", "in-interface": "lan0", "dst-address": []string{"198.51.100.11"}, "action": "drop"},
		{"name": "drop-not-parent", "from": "LAN", "to": "WAN", "in-interface": "!lan0", "dst-address": []string{"198.51.100.13"}, "action": "drop"},
		{"name": "out-by-parent", "from": "WAN", "to": "LAN", "out-interface": "lan0", "dst-address": []string{"192.0.2.10"}, "action": "drop"},
	}
	rows[fw.ManglePath] = []map[string]any{{"name": "lan-clamp", "chain": "forward", "action": "change-mss", "clamp-interface": "lan0", "new-mss": 1200}}
	rows[fw.NATPath] = []map[string]any{{"family": "ipv4", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "to-addresses": "192.0.2.5"}}
	return rows
}

func TestVMACCountsAsItsParent(t *testing.T) {
	pins := func(in *Input) {
		in.Return = []ReturnPin{{Iface: "wan0", Slot: 1, Route: 0x1000}, {Iface: "wan1", Slot: 2, Route: 0x2000, Owns: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}}
	}
	all := func(o *Output) string {
		var b strings.Builder
		for _, c := range o.Chains {
			for _, r := range flatRules(o, c) {
				b.WriteString(r.Text + "\n")
			}
		}
		return b.String()
	}
	lan := `{ "lan0", "fwv1-4", "fwv1-6" }`
	wan := `{ "wan0", "fwv2-4" }`
	cases := []struct {
		what        string
		vmac, plain string // the line's distinctive part with and without the virtual MAC
	}{
		{"a drop by in-interface", `iifname ` + lan + ` ip daddr 198.51.100.11`, `iifname "lan0" ip daddr 198.51.100.11`},
		{"a negated in-interface leaves the whole group out", `iifname != ` + lan + ` ip daddr 198.51.100.13`, `iifname != "lan0" ip daddr 198.51.100.13`},
		{"out-interface", `oifname ` + lan + ` ip daddr 192.0.2.10`, `oifname "lan0" ip daddr 192.0.2.10`},
		{"the clamp, leaving", `oifname ` + lan + ` meta l4proto tcp`, `oifname "lan0" meta l4proto tcp`},
		{"the clamp, arriving", `iifname ` + lan + ` meta l4proto tcp`, `iifname "lan0" meta l4proto tcp`},
		{"a dest-nat by in-interface", `iifname ` + wan + ` meta l4proto tcp th dport 8080`, `iifname "wan0" meta l4proto tcp th dport 8080`},
		{"the return mark", `ct state new iifname ` + wan + ` ct mark set`, `ct state new iifname "wan0" ct mark set`},
		{"the WAN guard of the other WAN", `oifname { "wan0", "fwv2-4" } ip saddr { 203.0.113.0/24 }`, `oifname { "wan0" } ip saddr { 203.0.113.0/24 }`},
	}
	vo := all(compile(t, vmacParentRows(true), pins))
	po := all(compile(t, vmacParentRows(false), pins))
	for _, c := range cases {
		if !strings.Contains(vo, c.vmac) {
			t.Errorf("%s: with use-vmac, no line with %q", c.what, c.vmac)
		}
		if !strings.Contains(po, c.plain) {
			t.Errorf("%s: control: no line with %q", c.what, c.plain)
		}
		if strings.Contains(po, "fwv") {
			t.Errorf("%s: control: a macvlan is named with no virtual MAC", c.what)
		}
	}
	if t.Failed() {
		t.Logf("with use-vmac:\n%s", vo)
	}
}

// Strict rpf (A-3174): the zone's rows skip the macvlans, and each macvlan is checked against its
// parent: the best route back leaves by the parent or the macvlan. Loose is unchanged. The control
// without use-vmac has the rows of before.
func TestVMACStrictRPFChecksTheParent(t *testing.T) {
	raw := chain(t, compile(t, vmacParentRows(true)), "raw_pre")
	for _, want := range []string{
		`iifname @z_LAN iifname != { "fwv1-4", "fwv1-6" } meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr . iif oif missing counter name "p_rpf_LAN" drop`,
		`iifname @z_LAN iifname != { "fwv1-4", "fwv1-6" } meta nfproto ipv6 ip6 saddr != :: fib saddr . iif oif missing counter name "p_rpf_LAN" drop`,
		`iifname "fwv1-4" meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr oifname != { "lan0", "fwv1-4" } counter name "p_rpf_LAN" drop`,
		`iifname "fwv1-4" meta nfproto ipv6 ip6 saddr != :: fib saddr oifname != { "lan0", "fwv1-4" } counter name "p_rpf_LAN" drop`,
		`iifname "fwv1-6" meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr oifname != { "lan0", "fwv1-6" } counter name "p_rpf_LAN" drop`,
		`iifname "fwv1-6" meta nfproto ipv6 ip6 saddr != :: fib saddr oifname != { "lan0", "fwv1-6" } counter name "p_rpf_LAN" drop`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("missing %q in:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "fwv2-4") {
		t.Errorf("the WAN's macvlan is in the LAN's rpf rows:\n%s", raw)
	}
	plain := chain(t, compile(t, vmacParentRows(false)), "raw_pre")
	if want := `iifname @z_LAN meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr . iif oif missing counter name "p_rpf_LAN" drop`; !strings.Contains(plain, want) || strings.Contains(plain, "fwv") {
		t.Errorf("control: want %q and no macvlan in:\n%s", want, plain)
	}
	rows := vmacParentRows(true)
	rows[fw.ZonePath][0]["rpf"] = "loose"
	loose := chain(t, compile(t, rows), "raw_pre")
	if want := `iifname @z_LAN meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr oif missing counter name "p_rpf_LAN" drop`; !strings.Contains(loose, want) || strings.Contains(loose, "oifname != {") {
		t.Errorf("loose: want %q unchanged in:\n%s", want, loose)
	}
}

// A macvlan name an interface row has is the operator's interface, not a macvlan (A-3178): it gets
// no zone of the parent's and no group. The control is the same pair with no such row.
func TestVMACNameTakenByARowIsNotAMacvlan(t *testing.T) {
	rows := vmacParentRows(true)
	rows["/interface/bridge"] = []map[string]any{{"name": "fwv1-4"}}
	o := compile(t, rows)
	s := setOf(o, "z_LAN")
	for _, e := range s.Elements {
		if e == `"fwv1-4"` {
			t.Errorf("an interface row named fwv1-4 is in the LAN zone: %v", s.Elements)
		}
	}
	fwd := chain(t, o, "pair_LAN.WAN")
	if !strings.Contains(fwd, `iifname { "lan0", "fwv1-6" } ip daddr 198.51.100.11`) {
		t.Errorf("want the group without the taken name:\n%s", fwd)
	}
}
