package netdev

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/routing"
)

// D-74: a prefix announced by BGP gets a rule ahead of the return path's band, sending what comes
// from it by its BGP table, on both families, and isn't also a routed-prefix source rule.
func TestAnnouncedPrefixesAreNotPinned(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		o := reg.Object(path)
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	const inst, tmpl = "01J0000000000000000000000A", "01J0000000000000000000000B"
	put(routing.BGPInstancePath, inst, map[string]any{"name": "edge", "as": 64512})
	put(routing.BGPTemplatePath, tmpl, map[string]any{"name": "t", "instance": inst, "network": []any{"198.51.100.8/29", "2001:db8:1000::/48"}})
	put(routing.BGPPeerPath, "01J0000000000000000000000C", map[string]any{"name": "a", "template": tmpl, "remote-address": "203.0.113.1", "remote-as": 64500})
	put(routing.BGPPeerPath, "01J0000000000000000000000D", map[string]any{"name": "off", "instance": inst, "remote-address": "203.0.113.9", "remote-as": 64501,
		"network": []any{"192.0.2.128/25"}, "disabled": true})
	e := &schema.Effective{Registry: reg, Config: b.Done()}
	ann := Announced(e)
	if len(ann) != 2 || ann[netip.MustParsePrefix("198.51.100.8/29")] != "main" {
		t.Fatalf("announced: %v", ann)
	}
	d := &RulesDesired{Prefs: map[string]int{}}
	if err := addAnnouncedRules(d, e, nil); err != nil {
		t.Fatal(err)
	}
	if len(d.Rules) != 2 {
		t.Fatalf("%d rules", len(d.Rules))
	}
	fams := map[int]bool{}
	for _, r := range d.Rules {
		if r.Pref < bandAnnouncedLo || r.Pref > bandAnnouncedHi || r.Pref >= bandReturnLo || r.Table != tableMain {
			t.Errorf("%+v isn't ahead of the return path, by main", r)
		}
		fams[r.Family] = true
	}
	if !fams[4] || !fams[6] {
		t.Error("not on both families")
	}
	// network-blackhole: a last resort blackhole for each prefix, on both families, only for the peer
	// that asks, and none for the disabled one.
	rd := &RoutesDesired{}
	addNetworkBlackholes(rd, e, map[string]uint32{"main": tableMain})
	if len(rd.Routes) != 0 {
		t.Fatal("blackholes with network-blackhole off")
	}
	b2 := schema.EmptyConfig().Edit()
	for _, p := range e.Config.Paths() {
		for _, r := range e.Config.Rows(p) {
			if p == routing.BGPTemplatePath {
				v, _ := reg.Object(p).Field("network-blackhole").Type.Normalize(true)
				r = r.With("network-blackhole", v)
			}
			b2.Put(p, r)
		}
	}
	addNetworkBlackholes(rd, &schema.Effective{Registry: reg, Config: b2.Done()}, map[string]uint32{"main": tableMain})
	if len(rd.Routes) != 2 || rd.Routes[0].Type != "blackhole" || rd.Routes[0].Metric != 254000 || rd.Routes[0].Proto != protoStatic {
		t.Fatalf("blackholes: %+v", rd.Routes)
	}
	if !announcedOverlaps(e, netip.MustParsePrefix("198.51.100.0/24")) || announcedOverlaps(e, netip.MustParsePrefix("192.0.2.128/25")) {
		t.Error("overlap: a routed prefix holding the announced block is announced; a disabled peer's isn't")
	}
}
