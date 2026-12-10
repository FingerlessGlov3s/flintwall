package ha_test

import (
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ha"
)

// M12-1: every object type has been reviewed for scope. A new one fails here until it has.
func TestEveryObjectReviewedForScope(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	if u := ha.Unreviewed(reg); len(u) != 0 {
		t.Errorf("object types nobody has reviewed for HA scope, in internal/schema/ha/scope.go: %v", u)
	}
	// The control: a registry with an object nobody reviewed.
	extra := &schema.Object{Path: "/zz/new", Title: "T", Help: "H", Kind: schema.Singleton,
		Fields: []schema.Field{{Name: "x", Type: schema.Bool, Help: "h"}}}
	r2, err := schema.NewRegistry(append(all.Objects(), extra))
	if err != nil {
		t.Fatal(err)
	}
	if u := ha.Unreviewed(r2); len(u) != 1 || u[0] != "/zz/new" {
		t.Errorf("an unreviewed object wasn't found: %v", u)
	}
	// Every reviewed path exists, so the list can't hold stale entries.
	for _, p := range ha.Reviewed() {
		if reg.Object(p) == nil {
			t.Errorf("%s is reviewed and isn't in the schema", p)
		}
	}
}

// Split and Merge: node fields and node objects stay in the overlay, and merging gives back the
// config.
func TestSplitMerge(t *testing.T) {
	reg, cfg := hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Config(t)
	sh, ov := ha.Split(reg, cfg)
	if r, _ := sh.Row("/system/ha/vrrp", hatest.LAN4); !r.Get("priority").IsZero() || r.Get("virtual-router-id").IsZero() {
		t.Errorf("shared row: priority %q, vrid %q", r.Get("priority"), r.Get("virtual-router-id"))
	}
	if r, ok := ov.Row("/system/ha/vrrp", hatest.LAN4); !ok || r.Get("priority").Int() != 150 {
		t.Error("the priority isn't in the overlay")
	}
	if len(sh.Rows("/ip/address")) != 0 || len(ov.Rows("/ip/address")) == 0 {
		t.Error("addresses are this box's own")
	}
	if r, _ := sh.Row("/system/ha", schema.SingletonID); r.Get("config-role").Str() != "" {
		t.Error("config-role replicated")
	}
	if !ha.Merge(reg, sh, ov).Equal(cfg) {
		t.Error("merge doesn't give back the config")
	}
}

// M11's routing on a pair: a dual-session peer's policy replicates, and its source address and
// the router ids stay on the box, on both families. A shared field next to each is the control.
func TestRoutingSplit(t *testing.T) {
	const peer4, peer6, inst = "01J0000000000000000000BGP4", "01J0000000000000000000BGP6", "01J0000000000000000000BGPN"
	rows := hatest.Pair().With(
		hatest.Row{Path: "/routing/bird", Fields: hatest.M{"router-id": "192.0.2.2", "hostname": "fw-a"}},
		hatest.Row{Path: "/routing/bgp/instance", ID: inst, Fields: hatest.M{"name": "main", "as": 64512, "router-id": "192.0.2.2", "ha-router-id": "192.0.2.250"}},
		hatest.Row{Path: "/routing/bgp/peer", ID: peer4, Fields: hatest.M{"name": "isp4", "instance": inst, "remote-address": "203.0.113.6",
			"remote-as": 64496, "local-address": "203.0.113.2", "next-hop-address": []any{"203.0.113.1"}}},
		hatest.Row{Path: "/routing/bgp/peer", ID: peer6, Fields: hatest.M{"name": "isp6", "instance": inst, "remote-address": "2001:db8:2::6",
			"remote-as": 64496, "local-address": "2001:db8:2::2", "next-hop-address": []any{"2001:db8:1::1"}}},
	)
	reg, cfg := rows.Config(t)
	sh, ov := ha.Split(reg, cfg)
	for _, c := range []struct{ id, own, vip string }{{peer4, "203.0.113.2", "203.0.113.1"}, {peer6, "2001:db8:2::2", "2001:db8:1::1"}} {
		s, _ := sh.Row("/routing/bgp/peer", c.id)
		o, ok := ov.Row("/routing/bgp/peer", c.id)
		if !s.Get("local-address").IsZero() || !ok || o.Get("local-address").Str() != c.own {
			t.Errorf("%s: local-address shared %q, overlay %q", c.id, s.Get("local-address"), o.Get("local-address"))
		}
		if nh := s.Get("next-hop-address").Items(); len(nh) != 1 || nh[0].Str() != c.vip || s.Get("remote-as").IsZero() {
			t.Errorf("%s: the VIP next hop or the AS didn't replicate: %v", c.id, nh)
		}
	}
	if s, _ := sh.Row("/routing/bgp/instance", inst); !s.Get("router-id").IsZero() || s.Get("as").Int() != 64512 {
		t.Errorf("instance: router-id %q shared, as %d", s.Get("router-id"), s.Get("as").Int())
	}
	// The pair's router id for active-only peers is the pair's, beside each box's own (A-659).
	if s, _ := sh.Row("/routing/bgp/instance", inst); s.Get("ha-router-id").Str() != "192.0.2.250" {
		t.Errorf("instance: ha-router-id %q didn't replicate", s.Get("ha-router-id"))
	}
	if o, _ := ov.Row("/routing/bgp/instance", inst); !o.Get("ha-router-id").IsZero() {
		t.Error("instance: ha-router-id is in the overlay")
	}
	if s, _ := sh.Row("/routing/bird", schema.SingletonID); !s.Get("router-id").IsZero() || !s.Get("hostname").IsZero() {
		t.Error("BIRD's router id or hostname replicated")
	}
	if o, _ := ov.Row("/routing/bird", schema.SingletonID); o.Get("router-id").Str() != "192.0.2.2" || o.Get("hostname").Str() != "fw-a" {
		t.Error("BIRD's router id or hostname isn't in the overlay")
	}
	if !ha.Merge(reg, sh, ov).Equal(cfg) {
		t.Error("merge doesn't give back the config")
	}
}

// E-HA-50: the secondary refuses a commit that changes the shared tree, takes one that changes only
// its own node settings, and takes the replicator's.
func TestSecondaryRefusesSharedCommits(t *testing.T) {
	sec := hatest.Pair().Set("/system/ha", hatest.M{"config-role": "secondary"})
	reg, prev := sec.Config(t)
	codes := func(rows hatest.Rows, source string) []string {
		_, next := rows.Config(t)
		var out []string
		for _, p := range schema.ValidateConfig(reg, next, prev, source) {
			out = append(out, p.Code)
		}
		return out
	}
	has := func(cs []string) bool {
		for _, c := range cs {
			if c == "E-HA-50" {
				return true
			}
		}
		return false
	}
	shared := sec.Set(hatest.LAN4, hatest.M{"virtual-router-id": 9})
	if !has(codes(shared, "")) {
		t.Error("a shared change on the secondary wasn't refused")
	}
	if has(codes(shared, ha.ReplicaSource)) {
		t.Error("the replicator's commit was refused")
	}
	if has(codes(sec.Set(hatest.LAN4, hatest.M{"priority": 90}), "")) {
		t.Error("a node change on the secondary was refused")
	}
	// The control: the same shared change on the primary.
	_, prim := hatest.Pair().Config(t)
	_, next := hatest.Pair().Set(hatest.LAN4, hatest.M{"virtual-router-id": 9}).Config(t)
	for _, p := range schema.ValidateConfig(reg, next, prim, "") {
		if p.Code == "E-HA-50" {
			t.Error("the primary refused a shared change")
		}
	}
}

// Two boxes set up apart and then paired hold the same vrrp rows under their own ids. The
// primary's shared tree, merged over the secondary's overlay, keeps the secondary's priorities,
// found by the rows' names, on both families' instances. The control: a row the primary renamed
// under the secondary's own id takes the primary's name, never the overlay's.
func TestMergeByNameAcrossIDs(t *testing.T) {
	regA, cfgA := hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Set(hatest.LAN6, hatest.M{"priority": 150}).Config(t)
	var rowsB hatest.Rows
	for _, r := range hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 90}).Set(hatest.LAN6, hatest.M{"priority": 80}).Set(hatest.WAN4, hatest.M{"priority": 70}) {
		if r.Path == "/system/ha/vrrp" && r.ID != hatest.WAN4 {
			r.ID = "01J0000000000000000000B" + r.ID[len(r.ID)-3:]
		}
		rowsB = append(rowsB, r)
	}
	_, cfgB := rowsB.Config(t)
	sh, _ := ha.Split(regA, cfgA)
	_, ov := ha.Split(regA, cfgB)
	m := ha.Merge(regA, sh, ov)
	for id, want := range map[string]int64{hatest.LAN4: 90, hatest.LAN6: 80} {
		r, ok := m.Row("/system/ha/vrrp", id)
		if !ok || r.Get("priority").Int() != want {
			t.Errorf("%s: priority %v, want the secondary's %d", id, r.Get("priority"), want)
		}
	}
	// WAN4 kept one id on both boxes: the primary renamed it, and the name is the primary's.
	_, cfgA2 := hatest.Pair().Set(hatest.WAN4, hatest.M{"name": "uplink4"}).Config(t)
	sh2, _ := ha.Split(regA, cfgA2)
	if r, _ := ha.Merge(regA, sh2, ov).Row("/system/ha/vrrp", hatest.WAN4); r.Get("name").Str() != "uplink4" || r.Get("priority").Int() != 70 {
		t.Errorf("the renamed row is %q at priority %v", r.Get("name").Str(), r.Get("priority"))
	}
}

// An addon's own objects are reviewed as the box's own wherever they're mounted, so they stay out
// of the shared tree and a replica doesn't drop them from the secondary. The control: an object
// outside /addon/ that nobody reviewed is still unreviewed.
func TestAddonObjectsAreNodeScoped(t *testing.T) {
	obj := func(p string) *schema.Object {
		return &schema.Object{Path: p, Title: "T", Help: "H", Kind: schema.Collection,
			Fields: []schema.Field{{Name: "x", Type: schema.Bool, Help: "h"}}}
	}
	reg, err := schema.NewRegistry(append(all.Objects(), obj("/addon/vpn-manager/tunnel"), obj("/zz/other")))
	if err != nil {
		t.Fatal(err)
	}
	if u := ha.Unreviewed(reg); len(u) != 1 || u[0] != "/zz/other" {
		t.Fatalf("unreviewed: %v", u)
	}
	b := schema.EmptyConfig().Edit()
	b.Put("/addon/vpn-manager/tunnel", schema.NewRow("01J00000000000000000000T01", "").With("x", schema.Bool.Example()))
	cfg := b.Done()
	sh, ov := ha.Split(reg, cfg)
	if len(sh.Rows("/addon/vpn-manager/tunnel")) != 0 || len(ov.Rows("/addon/vpn-manager/tunnel")) != 1 {
		t.Fatal("an addon's row isn't the box's own")
	}
	if !ha.Merge(reg, schema.EmptyConfig(), ov).Equal(cfg) {
		t.Error("a replica dropped the box's addon rows")
	}
}
