package fw

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A port map's status counts its own enabled entries, by family, and names the rows using it.
func TestPortMapStatus(t *testing.T) {
	const games, other = "01J0000000000000000000GAME", "01J00000000000000000000THR"
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		o := portMapObject(path)
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s=%v: %v", k, v, err)
			}
			r = r.With(k, val)
		}
		b.Put(path, r)
	}
	put(fwschema.PortMapPath, games, map[string]any{"name": "games"})
	put(fwschema.PortMapPath, other, map[string]any{"name": "other"})
	entry := func(id, mp, addr string, disabled bool) {
		put(fwschema.PortMapEntryPath, id, map[string]any{"map": mp, "protocol": "tcp", "external-port": 5000, "to-address": addr, "disabled": disabled})
	}
	entry("01J000000000000000000000E1", games, "192.0.2.10", false)
	entry("01J000000000000000000000E2", games, "192.0.2.11", false)
	entry("01J000000000000000000000E3", games, "2001:db8::10", false)
	entry("01J000000000000000000000E4", games, "192.0.2.12", true)
	entry("01J000000000000000000000E5", other, "192.0.2.13", false)
	put(fwschema.RulePath, "01J000000000000000000000R1", map[string]any{"port-map": games})
	put(fwschema.NATPath, "01J000000000000000000000N1", map[string]any{"port-map": other})
	c := b.Done()
	r, _ := c.Row(fwschema.PortMapPath, games)
	reg, err := schema.NewRegistry(fwschema.Objects())
	if err != nil {
		t.Fatal(err)
	}
	got := portMapStatus(&schema.Effective{Registry: reg, Config: c}, r)
	if got["mappings"] != 2 || got["pinholes"] != 1 || !slices.Equal(got["referenced-by"].([]string), []string{"rule 01J000000000000000000000R1"}) {
		t.Errorf("%v", got)
	}
}

func portMapObject(path string) *schema.Object {
	for _, o := range fwschema.Objects() {
		if o.Path == path {
			return o
		}
	}
	panic(path)
}
