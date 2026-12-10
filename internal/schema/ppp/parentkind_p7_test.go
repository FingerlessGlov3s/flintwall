package ppp_test

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A PPPoE client over an interface that carries no Ethernet frames warns, and one over an
// Ethernet port or a VLAN (the control) does not.
func TestPPPoEOverAnInterfaceWithNoEthernetWarns(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	row := func(path, id string, f map[string]any) schema.Row {
		rw := schema.NewRow(id, "")
		for k, v := range f {
			fd := reg.Object(path).Field(k)
			if fd == nil {
				t.Fatalf("%s has no field %s", path, k)
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			rw = rw.With(k, val)
		}
		return rw
	}
	for _, c := range []struct {
		name, path string
		fields     map[string]any
		warns      bool
	}{
		{"an Ethernet port (control)", "/interface/ethernet", map[string]any{"default-name": "pp0"}, false},
		{"a WireGuard interface", "/interface/wireguard", map[string]any{"name": "pp0"}, true},
		{"a GRE tunnel", "/interface/gre", map[string]any{"name": "pp0", "remote-address": "192.0.2.1"}, true},
		{"a loopback", "/interface/loopback", map[string]any{"name": "pp0"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := schema.EmptyConfig().Edit()
			b.Put(c.path, row(c.path, "01J00000000000000000000002", c.fields))
			b.Put("/interface/pppoe-client", row("/interface/pppoe-client", "01J00000000000000000000001", map[string]any{"name": "ppp0", "interface": "pp0"}))
			cfg := b.Done()
			var codes []string
			for _, p := range append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...) {
				codes = append(codes, p.Code)
			}
			if got := slices.Contains(codes, "W-PPP-9"); got != c.warns {
				t.Errorf("W-PPP-9 = %v, want %v (codes %v)", got, c.warns, codes)
			}
			if slices.Contains(codes, "E-PPP-9") {
				t.Errorf("the parent was not found: %v", codes)
			}
		})
	}
}
