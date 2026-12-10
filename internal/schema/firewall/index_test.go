package firewall_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// PolicyRow reads an index built once per config. Its answer for every pair must be what a
// scan of the policy rows in order gives: the first enabled row of the pair. A pair with a
// disabled row ahead of two enabled ones, a pair with only a disabled row, self, and a pair with
// no row at all.
func TestPolicyRowIsTheFirstEnabledRow(t *testing.T) {
	c := build(t, []cfgRow{
		zone("LAN", "lan0"), zone("WAN", "wan0"), zone("DMZ", "dmz0"),
		policy("LAN", "WAN", m{"disabled": true, "default-action": "reject"}),
		policy("LAN", "WAN", m{"tracking": "stateless", "default-action": "accept"}),
		policy("LAN", "WAN", m{"default-action": "drop"}),
		policy("WAN", "LAN", m{"disabled": true}),
		policy("self", "DMZ", m{"default-action": "accept"}),
	})
	names := fw.ZoneNames(c)
	word := func(v schema.Value) string {
		if n, ok := names[v.Str()]; ok {
			return n
		}
		return v.Str()
	}
	scan := func(p fw.Pair) (schema.Row, bool) {
		for _, r := range c.Rows(fw.PolicyPath) {
			if !r.Get("disabled").Bool() && word(r.Get("from")) == p.From && word(r.Get("to")) == p.To {
				return r, true
			}
		}
		return schema.Row{}, false
	}
	ends := []string{"self", "LAN", "WAN", "DMZ"}
	found := 0
	for _, a := range ends {
		for _, b := range ends {
			p := fw.Pair{From: a, To: b}
			want, wok := scan(p)
			got, ok := fw.PolicyRow(c, p)
			if ok != wok || !got.Equal(want) {
				t.Errorf("%s: row %s %v, want %s %v", p, got.ID, ok, want.ID, wok)
			}
			if ok {
				found++
			}
		}
	}
	// Controls: the pairs with an enabled row are found, and the right one of LAN>WAN's three.
	if found != 2 {
		t.Errorf("%d pairs have a row, want 2", found)
	}
	if r, _ := fw.PolicyRow(c, fw.Pair{From: "LAN", To: "WAN"}); r.Get("default-action").Str() != "accept" {
		t.Errorf("LAN>WAN is the row with default-action %s, want the first enabled one", r.Get("default-action").Str())
	}
	if !fw.Stateless(c, fw.Pair{From: "LAN", To: "WAN"}) || fw.Stateless(c, fw.Pair{From: "WAN", To: "LAN"}) {
		t.Error("LAN>WAN is stateless and WAN>LAN, with only a disabled row, is not")
	}
}

// E-FW-28 on entry rows reads a count built once per config. An entry row is a duplicate
// when another row of its alias has the same address once normalised, IPv4 and IPv6. Controls: a
// unique address, the same address in another alias, and an entry of an alias that doesn't exist.
func TestEntryRowDuplicates(t *testing.T) {
	entry := func(alias, addr string) cfgRow { return row(fw.EntryPath, m{"alias": alias, "address": addr}) }
	rows := []cfgRow{
		row(fw.AliasPath, m{"name": "a", "type": "host"}), row(fw.AliasPath, m{"name": "b", "type": "host"}),
		entry("a", "192.0.2.1"), entry("a", "192.0.2.1"), entry("a", "192.0.2.2"),
		entry("a", "2001:DB8::1"), entry("a", "2001:db8:0::1"), entry("a", "2001:db8::2"),
		entry("b", "192.0.2.1"), entry("b", "2001:db8::1"),
		entry("nope", "192.0.2.9"),
	}
	c := build(t, rows)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	ref := 0
	for _, p := range schema.ValidateRows(reg, c) {
		if p.Code == "E-FW-28" {
			got[p.ID] = true
		}
		if p.Code == "E-REF" && p.Path == fw.EntryPath {
			ref++
		}
	}
	// Expected: every pair, compared here.
	want := map[string]bool{}
	es := c.Rows(fw.EntryPath)
	for _, r := range es {
		for _, o := range es {
			if o.ID != r.ID && o.Get("alias") == r.Get("alias") && fw.NormalEntry(o.Get("address").Str()) == fw.NormalEntry(r.Get("address").Str()) {
				want[r.ID] = true
			}
		}
	}
	if len(want) != 4 {
		t.Fatalf("the expectation has %d duplicates, want 4: two IPv4 and two IPv6", len(want))
	}
	for id := range want {
		if !got[id] {
			t.Errorf("entry %s is a duplicate with no E-FW-28", id)
		}
	}
	for id := range got {
		if !want[id] {
			t.Errorf("entry %s has E-FW-28 and no duplicate", id)
		}
	}
	if ref != 1 {
		t.Errorf("%d E-REF for the entry of no alias, want 1", ref)
	}
}
