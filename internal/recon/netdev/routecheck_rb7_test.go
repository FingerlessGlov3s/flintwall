package netdev

import (
	"fmt"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// A-5483: a blackhole, unreachable or prohibit route with a check follows it, as the field's
// help says: out of the kernel while the check is down, in while it is up. It was read, flagged F and left in. Both
// families, every non-unicast type. Controls: the same route with no check is in whatever the checks are, an up check
// keeps it in, and a unicast route with a down check is still out (the rule that was there).
func TestANonUnicastRouteFollowsItsCheck(t *testing.T) {
	const good, bad = "01J0000000000000000000000G", "01J0000000000000000000000H"
	type rt struct{ path, dst, typ, check string }
	var rows []rt
	for _, typ := range []string{"blackhole", "unreachable", "prohibit"} {
		for _, fam := range []struct{ path, dst string }{{"/ip/route", "192.0.2.0/24"}, {"/ipv6/route", "2001:db8:5::/48"}} {
			for _, c := range []string{"", good, bad} {
				rows = append(rows, rt{fam.path, fam.dst, typ, c})
			}
		}
	}
	rows = append(rows, rt{"/ip/route", "203.0.113.0/24", "unicast", bad}, rt{"/ipv6/route", "2001:db8:6::/48", "unicast", bad})
	for i, r := range rows {
		t.Run(fmt.Sprintf("%s %s %s check=%q", r.path, r.typ, r.dst, r.check), func(t *testing.T) {
			id := fmt.Sprintf("01J00000000000000000000%03d", i)
			e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
				b.Put("/routing/check", row(t, o["/routing/check"], good, map[string]any{"name": "good", "target": "198.51.100.250"}))
				b.Put("/routing/check", row(t, o["/routing/check"], bad, map[string]any{"name": "bad", "target": "198.51.100.251"}))
				f := map[string]any{"dst-address": r.dst, "type": r.typ}
				if r.typ == "unicast" {
					gw := "198.51.100.1"
					if r.path == "/ipv6/route" {
						gw = "2001:db8:1::1"
					}
					f["gateway"] = []any{gw}
				}
				if r.check != "" {
					f["check"] = r.check
				}
				b.Put(r.path, row(t, o[r.path], id, f))
			})
			k := &Kernel{}
			k.init()
			k.checks = newCheckManager(time.Now)
			d, err := (&Routes{k: k}).Desired(e)
			if err != nil {
				t.Fatal(err)
			}
			rd := d.(*RoutesDesired)
			var spec *RouteSpec
			for j := range rd.Routes {
				if rd.Routes[j].Dst.String() == r.dst {
					spec = &rd.Routes[j]
				}
			}
			if spec == nil {
				t.Fatalf("no route for %s in %+v", r.dst, rd.Routes)
			}
			want := ""
			if r.check == bad {
				want = "check-failed"
			}
			w := emptyWorld()
			w.Checks = map[string]string{good: "up", bad: "down"}
			if got := newResolver(rd, w).resolve(spec).Reason; got != want {
				t.Errorf("reason %q, want %q", got, want)
			}
		})
	}
}
