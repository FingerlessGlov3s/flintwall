package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-3175: a /routing/rule on a virtual MAC's parent is written once more for each macvlan, at the same
// preference, as the hosts' traffic to the virtual MAC arrives on it; the oif too, and a lookup-only
// rule's blackhole comes with each. An inverted rule is written once, as two would match each other's
// traffic (W-HA-44 says so). The controls: the same rows with use-vmac off, and with HA off, give one
// rule each.
func TestRoutingRuleOnAVMACParentCoversTheMacvlan(t *testing.T) {
	const iifRule, oifRule, inv, other = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C", "01J0000000000000000000000D"
	build := func(haOn, vmac bool) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/system/ha", row(t, o["/system/ha"], schema.SingletonID, map[string]any{"disabled": !haOn, "config-role": "primary"}))
			for i, v := range []struct {
				id   string
				f    map[string]any
				name string
			}{
				{"01J00000000000000000000V04", map[string]any{"interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.1/24"}, "use-vmac": vmac}, "lan4"},
				{"01J00000000000000000000V06", map[string]any{"interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64"}, "use-vmac": vmac}, "lan6"},
			} {
				v.f["name"] = v.name
				x := row(t, o["/system/ha/vrrp"], v.id, v.f)
				x.Pos = string(rune('a' + i))
				b.Put("/system/ha/vrrp", x)
			}
			for i, r := range []struct {
				id     string
				fields map[string]any
			}{
				{iifRule, map[string]any{"interface": "lan0", "dst-address": "198.51.100.12/32", "action": "prohibit"}},
				{oifRule, map[string]any{"oif": "lan0", "action": "lookup-only-in-table", "table": "main", "family": "ipv6"}},
				{inv, map[string]any{"interface": "lan0", "invert": true, "action": "prohibit", "family": "ipv4"}},
				{other, map[string]any{"interface": "wan0", "action": "prohibit", "family": "ipv4"}},
			} {
				x := row(t, o["/routing/rule"], r.id, r.fields)
				x.Pos = string(rune('a' + i))
				b.Put("/routing/rule", x)
			}
		})
	}
	rules := func(e *schema.Effective) map[string][]RuleSpec {
		t.Helper()
		d, err := (&Rules{k: &Kernel{}}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]RuleSpec{}
		for _, r := range d.(*RulesDesired).Rules {
			out[r.Owner] = append(out[r.Owner], r)
		}
		return out
	}
	names := func(rs []RuleSpec, oif bool) map[string]int {
		out := map[string]int{}
		for _, r := range rs {
			n := r.IIF
			if oif {
				n = r.OIF
			}
			out[n] = r.Pref
		}
		return out
	}
	got := rules(build(true, true))
	iif := names(got[iifRule], false)
	if len(got[iifRule]) != 3 || iif["lan0"] == 0 || iif["fwv1-4"] != iif["lan0"] || iif["fwv1-6"] != iif["lan0"] {
		t.Errorf("the iif rule: want lan0, fwv1-4 and fwv1-6 at one preference, got %+v", got[iifRule])
	}
	oif := names(got[oifRule], true)
	if len(got[oifRule]) != 3 || oif["fwv1-4"] != oif["lan0"] || oif["fwv1-6"] != oif["lan0"] {
		t.Errorf("the oif rule: %+v", got[oifRule])
	}
	if bh := names(got[oifRule+" bound"], true); len(bh) != 3 || bh["fwv1-6"] != oif["lan0"]+1 {
		t.Errorf("the lookup-only rule's blackholes: want one for each, at the next preference, got %+v", got[oifRule+" bound"])
	}
	if len(got[inv]) != 1 || got[inv][0].IIF != "lan0" {
		t.Errorf("the inverted rule: want it once, on lan0, got %+v", got[inv])
	}
	if len(got[other]) != 1 {
		t.Errorf("a rule on an interface with no virtual MAC: %+v", got[other])
	}
	for _, c := range []struct {
		what       string
		haOn, vmac bool
	}{{"use-vmac off", true, false}, {"HA off", false, true}} {
		got := rules(build(c.haOn, c.vmac))
		if len(got[iifRule]) != 1 || got[iifRule][0].IIF != "lan0" || len(got[oifRule]) != 1 {
			t.Errorf("control, %s: want one rule each, got %+v and %+v", c.what, got[iifRule], got[oifRule])
		}
	}
}
