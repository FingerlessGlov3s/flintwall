package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A link made in a commit carries its own settings row's values, to be written while it is down
// and before it is brought up, and a forwarding of 0, which only closes. Controls: a link with no row
// carries nothing, and a row that leaves forwarding on does not write a 1 early.
func TestNewLinkCarriesItsSettingsToBeWrittenBeforeItIsUp(t *testing.T) {
	d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth0"}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], "01J00000000000000000000015", map[string]any{"name": "v6", "vlan-id": 6, "parent": "eth0"}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], "01J00000000000000000000016", map[string]any{"name": "v7", "vlan-id": 7, "parent": "eth0"}))
		b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], "01J0000000000000000000000A", map[string]any{"interface": "v5", "disable-ipv6": true, "forwarding": "no"}))
		b.Put("/ip/settings/interface", row(t, o["/ip/settings/interface"], "01J0000000000000000000000C", map[string]any{"interface": "v5", "forwarding": "no"}))
		b.Put("/ip/settings/interface", row(t, o["/ip/settings/interface"], "01J0000000000000000000000B", map[string]any{"interface": "v6", "forwarding": "yes"}))
		b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], "01J0000000000000000000000D", map[string]any{"interface": "v6", "forwarding": "yes"}))
	})
	preset := map[string]Values{}
	for _, l := range d.Links {
		preset[l.Name] = l.Preset
	}
	if p := preset["v5"]; p["ipv6/conf/v5/disable_ipv6"] != "1" || p["ipv4/conf/v5/forwarding"] != "0" || p["ipv6/conf/v5/forwarding"] != "0" {
		t.Errorf("v5: %v", p)
	}
	if p := preset["v6"]; p["ipv4/conf/v6/forwarding"] != "" || p["ipv6/conf/v6/forwarding"] != "" {
		t.Errorf("v6 would be opened early: %v", p)
	}
	if p := preset["v7"]; len(p) != 0 {
		t.Errorf("a link with no row carries %v", p)
	}
	// The plan's create op is the link as Desired made it, so it has the preset.
	a := actualFrom(d)
	delete(a.Links, "v5")
	for _, op := range s.Plan(d, a) {
		if act, ok := op.Data.(linkAction); ok && act.Do == "create" && act.Spec.Name == "v5" && act.Spec.Preset["ipv6/conf/v5/disable_ipv6"] == "1" {
			return
		}
	}
	t.Error("no create op for v5 carries its preset")
}

// A port that exists carries its row's settings too, to be written before it is raised, and the
// up op for it carries them. Controls: a port with no settings row carries nothing; a port that stays
// down (disabled) is not raised, so the plan has no up op for it.
func TestPortCarriesItsSettingsToBeWrittenBeforeItIsRaised(t *testing.T) {
	d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortB, map[string]any{"name": "eth1", "default-name": "eth1"}))
		b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], "01J0000000000000000000000A", map[string]any{"interface": "eth0", "disable-ipv6": true, "accept-ra": "0"}))
	})
	preset := map[string]Values{}
	for _, l := range d.Links {
		preset[l.Name] = l.Preset
	}
	if p := preset["eth0"]; p["ipv6/conf/eth0/disable_ipv6"] != "1" || p["ipv6/conf/eth0/accept_ra"] != "0" {
		t.Errorf("eth0 carries %v, want disable_ipv6 1 and accept_ra 0", p)
	}
	if p := preset["eth1"]; len(p) != 0 {
		t.Errorf("a port with no settings row carries %v", p)
	}
	a := twoPorts(false)
	for n, l := range a.Links {
		l.Up = false
		a.Links[n] = l
	}
	found := map[string]bool{}
	for _, op := range s.Plan(d, a) {
		if act, ok := op.Data.(linkAction); ok {
			for _, c := range act.Changes {
				if c.What == "up" && act.Spec.Preset["ipv6/conf/eth0/disable_ipv6"] == "1" {
					found[act.Spec.Name] = true
				}
			}
		}
	}
	if !found["eth0"] || found["eth1"] {
		t.Errorf("the up ops that carry eth0's settings: %v", found)
	}
}
