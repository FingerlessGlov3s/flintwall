package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A bridge port made again loses its VLAN table entries with the old device, so the
// plan has to put them back though the table read before the apply still holds them.
func TestRecreatedPortGetsItsTableAgain(t *testing.T) {
	build := func(vlanID int) (LinksDesired, *Links) {
		return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/bridge", row(t, o["/interface/bridge"], idBr, map[string]any{"name": "br0", "vlan-filtering": true}))
			b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": vlanID, "parent": "eth0"}))
			b.Put("/interface/bridge/port", row(t, o["/interface/bridge/port"], "01J00000000000000000000013", map[string]any{"interface": "v5", "bridge": "br0", "pvid": 10}))
			b.Put("/interface/bridge/vlan", row(t, o["/interface/bridge/vlan"], "01J00000000000000000000014", map[string]any{"bridge": "br0", "vlan-ids": []any{"20"}, "tagged": []any{"v5"}}))
		})
	}
	old, _ := build(5)
	a := actualFrom(old)
	a.Members = map[string]string{"v5": "br0"}
	v := a.Links["v5"]
	v.Master = "br0"
	a.Links["v5"] = v
	if len(old.Tables["br0"]) == 0 {
		t.Fatal("the config makes no table, so the test checks nothing")
	}
	a.Tables["br0"] = append([]VLANEntry(nil), old.Tables["br0"]...)

	tableOps := func(d LinksDesired, s *Links) (tables, recreates int) {
		for _, op := range s.Plan(d, a) {
			if op.Kind == "recreate" {
				recreates++
			}
			if act, ok := op.Data.(linkAction); ok && act.Do == "table" {
				tables++
				for _, e := range act.Add {
					if e.Port != "v5" {
						t.Errorf("table op adds for %s", e.Port)
					}
				}
			}
		}
		return
	}
	// Control: nothing changes, so nothing is planned.
	if tb, rc := tableOps(old, &Links{}); tb != 0 || rc != 0 {
		t.Fatalf("an unchanged box plans %d table ops and %d recreates", tb, rc)
	}
	// The VLAN id changes: the port is made again, and its entries with it.
	changed, s := build(6)
	tb, rc := tableOps(changed, s)
	if rc == 0 {
		t.Fatal("the port isn't recreated, so the test checks nothing")
	}
	if tb != 1 {
		t.Errorf("a recreated port plans %d table ops, want 1", tb)
	}
}
