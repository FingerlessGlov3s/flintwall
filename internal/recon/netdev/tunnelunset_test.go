package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// An optional tunnel setting taken off its row is taken off the kernel's tunnel too. The
// kernel copy holds what the row with the setting asked for, and the row without it must plan a
// change, and verify must report the difference. Controls: the same row twice plans nothing.
func TestUnsetTunnelSettingsAreTakenOff(t *testing.T) {
	const idT = "01J00000000000000000000021"
	type tun struct {
		name, path string
		with       map[string]any
		without    []string // the settings taken off in the second row
		kind       string   // what the change must be when one is taken off
	}
	for _, c := range []tun{
		{"gre4 local", "/interface/gre", map[string]any{"name": "g0", "remote-address": "198.51.100.2", "local-address": "192.0.2.1"}, []string{"local-address"}, "update"},
		{"gre6 local", "/interface/gre", map[string]any{"name": "g0", "remote-address": "2001:db8::2", "local-address": "2001:db8::1"}, []string{"local-address"}, "update"},
		{"gre interface", "/interface/gre", map[string]any{"name": "g0", "remote-address": "198.51.100.2", "interface": "eth0"}, []string{"interface"}, "update"},
		{"ipip interface", "/interface/ipip", map[string]any{"name": "t0", "remote-address": "198.51.100.2", "interface": "eth0"}, []string{"interface"}, "update"},
		{"sit interface", "/interface/sit", map[string]any{"name": "t0", "remote-address": "198.51.100.2", "interface": "eth0"}, []string{"interface"}, "update"},
		{"vxlan local", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "local-address": "192.0.2.1"}, []string{"local-address"}, "recreate"},
		{"vxlan local6", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "local-address": "2001:db8::1"}, []string{"local-address"}, "recreate"},
		{"vxlan group", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "group": "233.252.0.1", "interface": "eth0"}, []string{"group"}, "recreate"},
		{"vxlan group6", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "group": "ff0e::1", "interface": "eth0"}, []string{"group"}, "recreate"},
		{"vxlan interface", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "interface": "eth0"}, []string{"interface"}, "recreate"},
		{"vxlan src-port-range", "/interface/vxlan", map[string]any{"name": "x0", "vni": 100, "src-port-range": []any{40000, 50000}}, []string{"src-port-range"}, "recreate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			build := func(f map[string]any) (LinksDesired, *Links) {
				return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
					b.Put(c.path, row(t, o[c.path], idT, f))
				})
			}
			// The kernel copy of a tunnel as the rows make it, with an underlay link's index where a row names one.
			kernel := func(d LinksDesired) *LinksActual {
				a := actualFrom(d)
				for _, l := range d.Links {
					info := a.Links[l.Name]
					info.Up = true
					for _, at := range l.Attrs {
						if at.Ref != "" {
							info.Data[at.ID] = u32(int64(a.Links[at.Ref].Index))
						}
					}
					a.Links[l.Name] = info
				}
				return a
			}
			dWith, s := build(c.with)
			a := kernel(dWith)
			if ops := s.Plan(dWith, a); len(ops) != 0 {
				t.Fatalf("control: the row with its setting, against a kernel holding it, plans %v", ops)
			}
			if dr := verifyLinks(&dWith, a); len(dr) != 0 {
				t.Fatalf("control: verify reports %v", dr)
			}
			less := map[string]any{}
			for k, v := range c.with {
				less[k] = v
			}
			for _, k := range c.without {
				delete(less, k)
			}
			dLess, _ := build(less)
			ops := s.Plan(dLess, a)
			if len(ops) < 1 || ops[0].Kind != c.kind {
				t.Fatalf("taking %v off plans %v, want a %s first", c.without, ops, c.kind)
			}
			if dr := verifyLinks(&dLess, a); len(dr) == 0 {
				t.Errorf("verify reports nothing for %v left in the kernel", c.without)
			}
			// What the kernel then holds is what the row without it asks for: no plan, no drift.
			aLess := kernel(dLess)
			if ops := s.Plan(dLess, aLess); len(ops) != 0 {
				t.Errorf("after the change: %v", ops)
			}
			if dr := verifyLinks(&dLess, aLess); len(dr) != 0 {
				t.Errorf("after the change verify reports %v", dr)
			}
		})
	}
}
