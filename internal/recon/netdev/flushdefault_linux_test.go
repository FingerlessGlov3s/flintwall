//go:build linux

package netdev

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/ti-mo/conntrack"
)

// The owner's rule (A-1302). By default a withdrawal flushes only flows source-NATed to an
// address held on the withdrawn interface. The negative control is the owner's case: the box's own
// block, announced by BGP over both WANs, source-NATed to and held on the loopback, so valid by the
// surviving WAN: those flows are never flushed, held on WAN1 or not. And a WAN that is only
// masqueraded is left to the kernel: nothing to flush. Both families.
func TestDefaultFlushIsOnlyWhatsSourceNATedToTheDeadWAN(t *testing.T) {
	a := netip.MustParseAddr
	onWAN1 := []netip.Addr{a("198.51.100.17"), a("2001:db8:a1::1")}
	snat := []addrRange{{a("198.51.100.17"), a("198.51.100.17")}, {a("2001:db8:a1::1"), a("2001:db8:a1::1")}, {a("192.0.2.10"), a("192.0.2.10")}, {a("2001:db8:192::10"), a("2001:db8:192::10")}}
	keep := []netip.Prefix{p("192.0.2.0/24"), p("2001:db8:192::/64")} // announced by BGP over both WANs
	for fam, want := range map[int]netip.Addr{4: a("198.51.100.17"), 6: a("2001:db8:a1::1")} {
		got := onlySNAT(flushTargets(onWAN1, keep, fam), snat)
		if len(got) != 1 || got[0] != want {
			t.Errorf("IPv%d: targets %v, want only %v", fam, got, want)
		}
		// The block's address held on WAN1 too, as with no BGP: still kept, as it's announced.
		withBlock := append(slices.Clone(onWAN1), a("192.0.2.10"), a("2001:db8:192::10"))
		if got := onlySNAT(flushTargets(withBlock, keep, fam), snat); len(got) != 1 || got[0] != want {
			t.Errorf("IPv%d, the block's address on WAN1 as well: targets %v", fam, got)
		}
		// Only masquerade on WAN1: no source-nat names its address, so nothing.
		if got := onlySNAT(flushTargets(onWAN1, keep, fam), snat[2:]); len(got) != 0 {
			t.Errorf("IPv%d, WAN1 only masqueraded: targets %v, want none", fam, got)
		}
	}
	// What that ends in conntrack: the flows NATed to WAN1's own address go; those NATed to the
	// block's address, valid by WAN2, stay.
	flows := []conntrack.Flow{
		ctFlow("10.0.0.1", "198.51.100.17", true),
		ctFlow("fd00::1", "2001:db8:a1::1", true),
		ctFlow("10.0.0.2", "192.0.2.10", true),
		ctFlow("fd00::2", "2001:db8:192::10", true),
	}
	c := &fakeCT{flows: flows}
	n, err := killNATedVia(context.Background(), c, onlySNAT(append(flushTargets(onWAN1, keep, 4), flushTargets(onWAN1, keep, 6)...), snat), nil)
	if err != nil || n != 2 || !slices.Equal(c.deleted, []string{"10.0.0.1", "fd00::1"}) {
		t.Errorf("ended %d %v, err %v: the block's flows must survive", n, c.deleted, err)
	}
}
