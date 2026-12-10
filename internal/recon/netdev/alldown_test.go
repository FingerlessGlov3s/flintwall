package netdev

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// When every check of a destination is down, a route with if-all-checks-down=keep stays in,
// so the box keeps a way out when the probes' targets fail rather than the links. Off by default,
// as fail-closed is the rule: the control is the same with withdraw, which takes both out. With one
// check up, the other's route goes, keep or not, as there is a proven way out. Both families.
func TestKeepWhenEveryCheckIsDown(t *testing.T) {
	const c1, c2, r1, r2 = "01J0000000000000000000000C", "01J0000000000000000000000D", "01J0000000000000000000000R", "01J0000000000000000000000S"
	for _, f := range []struct{ name, def, gw1, gw2 string }{
		{"IPv4", "0.0.0.0/0", "198.51.100.18", "198.51.100.34"},
		{"IPv6", "::/0", "2001:db8:a1::2", "2001:db8:a2::2"},
	} {
		plan := func(mode string, up map[string]string) []string {
			e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
				ck := o["/routing/check"]
				b.Put(ck.Path, row(t, ck, c1, map[string]any{"name": "a", "target": "203.0.113.1", "gateway": f.gw1}))
				b.Put(ck.Path, row(t, ck, c2, map[string]any{"name": "b", "target": "203.0.113.2", "gateway": f.gw2}))
				putRoute(t, b, o, r1, map[string]any{"dst-address": f.def, "gateway": []any{f.gw1}, "check": c1, "if-all-checks-down": mode})
				putRoute(t, b, o, r2, map[string]any{"dst-address": f.def, "gateway": []any{f.gw2}, "check": c2, "distance": 3, "if-all-checks-down": mode})
			})
			k := &Kernel{checks: newCheckManager(nil)}
			k.init()
			s := &Routes{k: k}
			rd, err := s.Desired(e)
			if err != nil {
				t.Fatal(err)
			}
			d := rd.(*RoutesDesired)
			act := actualWith()
			act.World.Links["wan1"], act.World.Links["wan2"] = true, true
			act.World.Connected = append(act.World.Connected, Connected{Prefix: p("198.51.100.16/28"), Iface: "wan1"}, Connected{Prefix: p("198.51.100.32/28"), Iface: "wan2"},
				Connected{Prefix: p("2001:db8:a1::/64"), Iface: "wan1"}, Connected{Prefix: p("2001:db8:a2::/64"), Iface: "wan2"})
			for i := range d.Routes {
				r := &d.Routes[i]
				if r.Kind != "static" {
					continue
				}
				dev := "wan1"
				if r.Metric > 1000 {
					dev = "wan2"
				}
				gw := r.Hops[0].Addr
				act.Routes[r.Key] = KernelRoute{Key: r.Key, Table: r.Table, Dst: r.Dst, Metric: r.Metric, Type: "unicast", Proto: protoStatic, Scope: scopeGlobal, Hops: []KernelHop{{Gw: gw, Dev: dev, Weight: 1}}}
				act.Owned[r.Key] = true
			}
			act.World.Checks = up
			var out []string
			for _, op := range s.Plan(d, act) {
				if op.Kind == "withdraw" {
					out = append(out, op.Object)
				}
			}
			slices.Sort(out)
			return out
		}
		down := map[string]string{c1: "down", c2: "down"}
		if w := plan("keep", down); len(w) != 0 {
			t.Errorf("%s: every check down, keep: %v withdrawn", f.name, w)
		}
		if w := plan("withdraw", down); len(w) != 2 {
			t.Errorf("%s: the control, withdraw: %v, want both out", f.name, w)
		}
		if w := plan("keep", map[string]string{c1: "up", c2: "down"}); len(w) != 1 {
			t.Errorf("%s: one check up, so the other's route goes, keep or not: %v", f.name, w)
		}
	}
}
