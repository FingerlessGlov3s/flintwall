package netdev

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-785: with the return path on, what the box sends from an interface's own address leaves by that
// interface: a pair of rules a source address, main without its default and then the interface's
// table, for configured and published addresses alike (a VPN tunnel's is an addon's), never a
// link-local one. They're behind every user rule (A-792), so a user's rule, such as a kill switch's
// lookup-only one, decides first; TestFirstMatchTerminates and TestRuleSelectorsSteerTraffic read
// that from traffic. With a single default, there's no return path, and no such rule (the control).
func TestOwnAddressesLeaveByTheirInterface(t *testing.T) {
	k := &Kernel{}
	k.init()
	r := &Rules{k: k}
	const tbl = "01J000000000000000000000TB"
	build := func(two bool) *schema.Effective {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000A", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%wan0"}}))
			if two {
				b.Put("/routing/table", row(t, o["/routing/table"], tbl, map[string]any{"name": "vpn"}))
				b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000B", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"vpn0"}, "routing-table": tbl}))
			}
			b.Put("/ip/address", row(t, o["/ip/address"], "01J0000000000000000000000C", map[string]any{"address": "192.0.2.2/24", "interface": "wan0"}))
			b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J0000000000000000000000D", map[string]any{"address": "fe80::2/64", "interface": "wan0"}))
		})
		// The tunnel's address, as an addon publishes it.
		pub := schema.RowKey{Path: "/ip/address", ID: "01J0000000000000000000000E"}
		v4, _ := e.Registry.Object("/ip/address").Field("address").Type.Normalize("10.10.0.2/32")
		dev, _ := e.Registry.Object("/ip/address").Field("interface").Type.Normalize("vpn0")
		e.Managed = schema.Layer{Rows: map[schema.RowKey]schema.Row{pub: schema.NewRow(pub.ID, "").With("address", v4).With("interface", dev)},
			RowOwners: map[schema.RowKey]string{pub: "addon:vpn"}}
		e.IDs = map[schema.PoolName]map[string]uint32{
			schema.PoolTable:       {returnOwner("wan0", 4): 1001, returnOwner("wan0", 6): 1002, returnOwner("vpn0", 4): 1003, returnOwner("vpn0", 6): 1004},
			schema.PoolRoutingMark: {"return:wan0": 1, "return:vpn0": 2},
			schema.PoolReturn:      {"return:wan0": 1, "return:vpn0": 2},
		}
		return e
	}
	d := &RulesDesired{Prefs: map[string]int{}}
	if err := r.addReturnRules(d, build(true), nil); err != nil {
		t.Fatal(err)
	}
	got := map[string][]RuleSpec{}
	for _, s := range d.Rules {
		if s.Src.IsValid() {
			got[s.Src.String()] = append(got[s.Src.String()], s)
		}
	}
	for src, table := range map[string]uint32{"10.10.0.2/32": 1003, "192.0.2.2/32": 1001} {
		rs := got[src]
		if len(rs) != 2 || rs[0].Table != tableMain || rs[0].Suppress != 0 || rs[1].Table != table || rs[1].Pref != rs[0].Pref+1 || rs[0].Pref <= bandRulesHi || rs[0].Pref < bandOwnLo || rs[1].Pref > bandOwnHi || rs[1].Pref >= mainPrefFirst {
			t.Errorf("%s: %+v", src, rs)
		}
	}
	if len(got) != 2 {
		t.Errorf("source rules for %d addresses, want 2 (no link-local): %v", len(got), got)
	}
	d = &RulesDesired{Prefs: map[string]int{}}
	if err := r.addReturnRules(d, build(false), nil); err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Rules {
		if s.Src.IsValid() {
			t.Errorf("one default, yet a source rule: %+v", s)
		}
	}
	_ = netip.Prefix{}
}
