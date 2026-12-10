//go:build linux

package dhcpd

import (
	"net/netip"
	"testing"
)

// The routes a stopped core left are the ones on a served interface, through a link-local
// next hop, that no delegation wants. The controls: a made route, a bound delegation's route whose
// router is not known yet, another interface's route and a global next hop stay.
func TestStaleRoutesAreOnlyOurLeftovers(t *testing.T) {
	r := func(dst, via, iface string) route {
		return route{dst: netip.MustParsePrefix(dst), via: netip.MustParseAddr(via), iface: iface}
	}
	made := r("2001:db8:1:10::/60", "fe80::1", "lan0")
	left := r("2001:db8:1:20::/60", "fe80::2", "lan0")
	bound := r("2001:db8:1:30::/60", "fe80::3", "lan0")
	other := r("2001:db8:1:40::/60", "fe80::4", "lan1")
	global := r("2001:db8:1:50::/60", "2001:db8:ff::1", "lan0")
	have := []route{made, left, bound, other, global}
	got := staleRoutes(have, map[string]route{"k": made}, map[string]bool{"lan0": true}, map[netip.Prefix]bool{bound.dst: true})
	if len(got) != 1 || got[0] != left {
		t.Errorf("stale: %v, want only %v", got, left)
	}
}
