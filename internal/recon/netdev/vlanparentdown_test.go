package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-3946: a VLAN over a parent whose row is disabled is left down, with the reason said, and a
// commit that disables the trunk is not undone by the VLAN's own up. Controls: an enabled parent, and a
// VLAN with loose-binding, which the kernel lets stay up.
func TestVLANOverADisabledParentIsLeftDown(t *testing.T) {
	const idVLAN = "01J000000000000000000000V1"
	build := func(parentDisabled bool, loose bool) LinksDesired {
		d, _ := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth1", "default-name": "eth1", "disabled": parentDisabled}))
			b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth1", "loose-binding": loose}))
		})
		return d
	}
	vlan := func(d LinksDesired) LinkSpec {
		for _, l := range d.Links {
			if l.Name == "v5" {
				return l
			}
		}
		t.Fatal("no v5")
		return LinkSpec{}
	}
	if l := vlan(build(false, false)); !l.Up || l.HeldDown != "" {
		t.Errorf("control: a VLAN over an enabled port is held: %+v", l)
	}
	if l := vlan(build(true, true)); !l.Up || l.HeldDown != "" {
		t.Errorf("control: a loose-binding VLAN is held: %+v", l)
	}
	d := build(true, false)
	if l := vlan(d); l.Up || !strings.Contains(l.HeldDown, "eth1") {
		t.Fatalf("a VLAN over a disabled port is wanted up, or says nothing: %+v", l)
	}
	// The kernel has the VLAN down already (it follows its parent): nothing is planned and no drift
	// undoes the commit; Verify says why it is down, and does not insist.
	a := actualFrom(d)
	v := a.Links["v5"]
	v.Up = false
	a.Links["v5"] = v
	p := a.Links["eth1"]
	p.Up, p.Kind, p.PermMAC = false, "ethernet", "02:00:00:00:00:0a"
	a.Links["eth1"] = p
	a.Ports["02:00:00:00:00:0a"] = "eth1"
	s := &Links{}
	for _, op := range s.Plan(d, a) {
		if la, ok := op.Data.(linkAction); ok && la.Spec.Name == "v5" {
			t.Errorf("the held VLAN plans %s: %s", op.Kind, op.Detail)
		}
	}
	said := false
	for _, dr := range verifyLinks(&d, a) {
		if dr.Object == "vlan v5" || strings.Contains(dr.Object, "v5") {
			if dr.MustHold {
				t.Errorf("a held VLAN's drift would undo a commit: %+v", dr)
			}
			if dr.Field == "up" && strings.Contains(dr.Got, "its parent eth1 is disabled") {
				said = true
			}
		}
	}
	if !said {
		t.Errorf("Verify does not say why v5 is down")
	}
	// Control: the same VLAN up in the kernel over the disabled parent is taken down.
	v.Up = true
	a.Links["v5"] = v
	downs := 0
	for _, op := range s.Plan(d, a) {
		if la, ok := op.Data.(linkAction); ok && la.Spec.Name == "v5" {
			for _, c := range la.Changes {
				if c.What == "up" {
					downs++
				}
			}
		}
	}
	if downs != 1 {
		t.Errorf("a VLAN up over a disabled parent is not planned down: %d", downs)
	}
}
