package main

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// What reaches the firewall from an addon's row: its zones and outbound-interfaces when it's
// enabled (A-781), and nothing when it's disabled, by default or by hand, or for another addon's row.
func TestAddonGrantsReachTheFirewall(t *testing.T) {
	row := func(name string, disabled any) schema.Row {
		r := schema.NewRow(schema.NewID(), "")
		for k, v := range map[string]any{"name": name, "disabled": disabled, "outbound-zones": []any{"WAN"}, "listen-zones": []any{"LAN"}, "outbound-interfaces": []any{"wg0", "wan1"}} {
			if v == nil {
				continue
			}
			val, err := system.Addon.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(k, err)
			}
			r = r.With(k, val)
		}
		return r
	}
	for _, c := range []struct {
		name    string
		r       schema.Row
		granted bool
	}{
		{"enabled", row("vpn", false), true},
		{"disabled", row("vpn", true), false},
		{"disabled by default", row("vpn", nil), false},
		{"another addon's row", row("other", false), false},
	} {
		b := schema.EmptyConfig().Edit()
		b.Put(system.AddonPath, c.r)
		n := nft.AddonNet{Name: "vpn"}
		addonGrants(b.Done(), &n)
		got := slices.Equal(n.Zones, []string{"WAN"}) && slices.Equal(n.ListenZones, []string{"LAN"}) && slices.Equal(n.Interfaces, []string{"wg0", "wan1"})
		none := len(n.Zones)+len(n.ListenZones)+len(n.Interfaces) == 0
		if c.granted && !got || !c.granted && !none {
			t.Errorf("%s: %+v", c.name, n)
		}
	}
}
