package netdev

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A pool row's host part is a placeholder until the pool has a piece, so a check on that
// interface has no known source (and an unscoped reply rule), and a static row still is one. IPv6 and IPv4.
func TestCheckSourcesSkipAPoolRowWaiting(t *testing.T) {
	check := func(extra map[string]any, target string) []netip.Addr {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			f := map[string]any{"address": "::1/64", "interface": "lan0"}
			for k, v := range extra {
				f[k] = v
			}
			b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A9", f))
			b.Put("/routing/check", row(t, o["/routing/check"], "01J000000000000000000000C9", map[string]any{"target": target, "source-interface": "lan0"}))
		})
		return checkSources(e, e.Rows("/routing/check")[0], netip.MustParseAddr(target))
	}
	if got := check(map[string]any{"from-pool": "lanpool"}, "2001:db8::1"); len(got) != 0 {
		t.Errorf("a waiting pool row is a source: %v", got)
	}
	// Control: the same address as a static row is one.
	if got := check(nil, "2001:db8::1"); len(got) != 1 || got[0] != netip.MustParseAddr("::1") {
		t.Errorf("a static IPv6 row: %v", got)
	}
	// IPv4 control.
	e4 := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/address", row(t, o["/ip/address"], "01J000000000000000000000A8", map[string]any{"address": "192.0.2.5/24", "interface": "lan0"}))
		b.Put("/routing/check", row(t, o["/routing/check"], "01J000000000000000000000C8", map[string]any{"target": "192.0.2.9", "source-interface": "lan0"}))
	})
	if got := checkSources(e4, e4.Rows("/routing/check")[0], netip.MustParseAddr("192.0.2.9")); len(got) != 1 {
		t.Errorf("a static IPv4 row: %v", got)
	}
}
