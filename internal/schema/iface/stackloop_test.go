package iface

import (
	"runtime/debug"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// Rows that name each other as their underlay used to recurse without end in
// validation, which ended the core. Each case runs under a short stack so a regression fails
// fast and not after a gigabyte.
func TestUnderlayRingsAreRefused(t *testing.T) {
	r := reg(t)
	vx := func(name, under string) rowSpec {
		return rowSpec{VXLAN.Path, map[string]any{"name": name, "vni": 10, "interface": under}}
	}
	vl := func(name, parent string, id int) rowSpec {
		return rowSpec{VLAN.Path, map[string]any{"name": name, "parent": parent, "vlan-id": id}}
	}
	base := rowSpec{Loopback.Path, map[string]any{"name": "lo0"}}
	cases := []struct {
		name      string
		bad, good []rowSpec
	}{
		{"two VXLANs on each other",
			[]rowSpec{vx("vxa", "vxb"), vx("vxb", "vxa")},
			[]rowSpec{vx("vxa", "vxb"), vx("vxb", "lo0"), base}},
		{"three VXLANs in a ring",
			[]rowSpec{vx("vxa", "vxb"), vx("vxb", "vxc"), vx("vxc", "vxa")},
			[]rowSpec{vx("vxa", "vxb"), vx("vxb", "vxc"), vx("vxc", "lo0"), base}},
		{"a VXLAN on itself",
			[]rowSpec{vx("vxa", "vxa")},
			[]rowSpec{vx("vxa", "lo0"), base}},
		{"two VLANs on each other",
			[]rowSpec{vl("va", "vb", 5), vl("vb", "va", 6)},
			[]rowSpec{vl("va", "vb", 5), vl("vb", "lo0", 6), base}},
		{"a VLAN and a VXLAN on each other",
			[]rowSpec{vl("va", "vxa", 5), vx("vxa", "va")},
			[]rowSpec{vl("va", "vxa", 5), vx("vxa", "lo0"), base}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			old := debug.SetMaxStack(16 << 20)
			defer debug.SetMaxStack(old)
			if ps := problems(t, r, c.bad); !has(ps, "E-IF-LOOP") {
				t.Errorf("E-IF-LOOP didn't fire: %+v", ps)
			}
			if ps := problems(t, r, c.good); has(ps, "E-IF-LOOP") {
				t.Errorf("E-IF-LOOP fired on the control: %+v", ps)
			}
		})
	}
}

func TestEffectiveMTUOfARingCantTell(t *testing.T) {
	r := reg(t)
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, kv map[string]any) {
		row := schema.NewRow(id, "")
		for n, v := range kv {
			val, err := r.Object(path).Field(n).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(n, val)
		}
		b.Put(path, row)
	}
	put(VXLAN.Path, "01J0000000000000000000000A", map[string]any{"name": "vxa", "vni": 10, "interface": "vxb"})
	put(VXLAN.Path, "01J0000000000000000000000B", map[string]any{"name": "vxb", "vni": 11, "interface": "vxa"})
	put(VXLAN.Path, "01J0000000000000000000000C", map[string]any{"name": "vxc", "vni": 12, "interface": "lo0"})
	put(Loopback.Path, "01J0000000000000000000000D", map[string]any{"name": "lo0", "mtu": 1500})
	c := b.Done()
	if m, ok := EffectiveMTU(c, "vxa"); ok {
		t.Errorf("a ring gave an MTU of %d", m)
	}
	// Control: a chain that ends gives its real value (1500 less the IPv4 outer headers).
	if m, ok := EffectiveMTU(c, "vxc"); !ok || m != 1450 {
		t.Errorf("vxc = %d, %v, want 1450", m, ok)
	}
}

// These names are directories the kernel already keeps under every conf/ path.
func TestReservedInterfaceNames(t *testing.T) {
	for _, n := range []string{"all", "default"} {
		if _, err := schema.IfName.Normalize(n); err == nil {
			t.Errorf("%q was accepted as an interface name", n)
		}
	}
	for _, n := range []string{"all0", "default1", "eth0", "lo"} {
		if _, err := schema.IfName.Normalize(n); err != nil {
			t.Errorf("%q was refused: %v", n, err)
		}
	}
	r := reg(t)
	bad := []rowSpec{{GRE.Path, map[string]any{"name": "lo", "remote-address": "192.0.2.1"}}}
	good := []rowSpec{{GRE.Path, map[string]any{"name": "lo1", "remote-address": "192.0.2.1"}}}
	if ps := problems(t, r, bad); !has(ps, "E-IF-RESERVED") {
		t.Errorf("a tunnel named lo wasn't refused: %+v", ps)
	}
	if ps := problems(t, r, good); has(ps, "E-IF-RESERVED") {
		t.Errorf("control refused: %+v", ps)
	}
}

// NETDEV-RINGS-1: every field of an interface object that puts it on another interface is in the ring
// check's table. A new field of that kind (WireGuard gaining an interface to bind to, say) fails here
// until it is listed, so a ring through it can't get past validation. The control is a field that
// names an interface and is not an underlay.
func TestRingEdgesCoverEveryUnderlayField(t *testing.T) {
	r := reg(t)
	listed := map[string]bool{}
	for _, e := range ringEdges {
		listed[e.path+" "+e.field] = true
	}
	// Fields that name an interface without stacking on it: a bridge port's bridge and port are
	// one level, and a veth's peer is a name it makes, not one it sits on.
	notStacked := map[string]bool{"/interface/bridge/port interface": true, "/interface/bridge/port bridge": true, "/interface/bridge/vlan bridge": true}
	for _, path := range append(append([]string{}, interfacePaths...), "/interface/bridge/port", "/interface/bridge/vlan") {
		o := r.Object(path)
		if o == nil {
			t.Fatalf("no object %s", path)
		}
		for _, f := range o.Fields {
			if f.Name != "interface" && f.Name != "parent" && f.Name != "underlay-interface" && f.Name != "bridge" {
				continue
			}
			key := path + " " + f.Name
			if !listed[key] && !notStacked[key] {
				t.Errorf("%s names an interface and is in neither the ring check's table nor the list of fields that don't stack", key)
			}
		}
	}
	// The control: the check does see the fields it lists, and the not-stacked ones are real fields.
	for k := range notStacked {
		path, field, _ := strings.Cut(k, " ")
		if r.Object(path).Field(field) == nil {
			t.Errorf("%s is listed as a field that doesn't stack, and doesn't exist", k)
		}
	}
	for k := range listed {
		path, field, _ := strings.Cut(k, " ")
		if o := r.Object(path); o != nil && o.Field(field) == nil {
			t.Errorf("%s is in the ring check's table and doesn't exist", k)
		}
	}
}
