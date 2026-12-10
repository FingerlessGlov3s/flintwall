package netdev

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// Drives is everything that depends on a check, each with its state: a route row's by the
// kernel, and a BGP peer's, an HA tracker's and a shaper's by what the check's verdict does to it.
// A row that names another check isn't listed (the control).
func TestCheckDrivesListsEveryUser(t *testing.T) {
	const chk, other = "01J0000000000000000000000C", "01J0000000000000000000000D"
	const r4, r6, rOther = "01J0000000000000000000000R", "01J0000000000000000000000S", "01J0000000000000000000000T"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		put := func(path, id string, f map[string]any) { b.Put(path, row(t, o[path], id, f)) }
		put("/routing/check", chk, map[string]any{"name": "up1", "target": "198.51.100.250"})
		put("/routing/check", other, map[string]any{"name": "up2", "target": "198.51.100.251"})
		put("/ip/route", r4, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.18"}, "check": chk})
		put("/ipv6/route", r6, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a1::2"}, "check": chk})
		put("/ip/route", rOther, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"198.51.100.18"}, "check": other})
		put("/routing/bgp/peer", "01J0000000000000000000000P", map[string]any{"name": "isp1", "remote-address": "198.51.100.18", "remote-as": 64512, "check": chk})
		put("/queue/shaper", "01J0000000000000000000000Q", map[string]any{"interface": "wan1", "direction": "egress", "bandwidth": "100M", "rate-by-check": []any{"up1=10M"}})
	})
	inKernel := func(id string) (bool, bool) { return id == r4, id == r4 || id == r6 }
	got := drivesOf(e, chk, "down", inKernel)
	for _, want := range []string{
		"route 0.0.0.0/0 table main: in the kernel",
		"route ::/0 table main: out of the kernel",
		"/routing/bgp/peer isp1 check: disabled",
		"/queue/shaper wan1 rate-by-check: its rate not in use",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("drives %q, missing %q", got, want)
		}
	}
	if len(got) != 4 {
		t.Errorf("drives %q: the route that names the other check is listed, or something is twice", got)
	}
	if up := drivesOf(e, chk, "up", inKernel); !slices.Contains(up, "/routing/bgp/peer isp1 check: enabled") {
		t.Errorf("with the check up: %q", up)
	}
}
