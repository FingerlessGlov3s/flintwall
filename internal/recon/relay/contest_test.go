package relay

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
)

// With route-pd, a Reply for a held delegation relayed to another host (a host that
// copied the router's DUID and IAID) does not move the route unless the old router has stopped
// answering neighbour discovery. IPv6 only: DHCPv4 has no delegation.
func TestContestedDelegationKeepsItsRoute(t *testing.T) {
	p := pfx("2001:db8:100::/56")
	for _, c := range []struct {
		name  string
		alive bool
		err   error
		via   string // where the route is after
		moved bool
	}{
		{"the old router still answers", true, nil, "fe80::1 on lan1", false},
		{"the probe could not be made", false, errors.New("no netlink"), "fe80::1 on lan1", false},
		{"the old router is gone (control)", false, nil, "fe80::bad on lan1", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKernel()
			var mu sync.Mutex
			var probed []string
			r := newRoutes()
			r.install, r.conflict = k.install, func(netip.Prefix) error { return nil }
			r.probe = func(router, iface string) (bool, error) {
				mu.Lock()
				probed = append(probed, router+" on "+iface)
				mu.Unlock()
				return c.alive, c.err
			}
			if err := r.set("r1", p, adr("fe80::1"), "lan1", 3600, 8); err != nil {
				t.Fatal(err)
			}
			var gotMoved *bool
			if err := r.setWith("r1", p, adr("fe80::bad"), "lan1", 3600, 8, func(kept, claimant netip.Addr, moved bool, err error) {
				gotMoved = &moved
			}); err != nil {
				t.Fatal(err)
			}
			r.wg.Wait()
			if len(probed) != 1 || probed[0] != "fe80::1 on lan1" {
				t.Errorf("probed %v, want the old router once", probed)
			}
			if gotMoved == nil || *gotMoved != c.moved {
				t.Errorf("outcome moved=%v, want %v", gotMoved, c.moved)
			}
			if got := k.m[p]; got != c.via {
				t.Errorf("the kernel's route is via %q, want %q", got, c.via)
			}
			if got := r.m[p].via; got.String() != netip.MustParseAddr(c.via[:len(c.via)-len(" on lan1")]).String() {
				t.Errorf("the table says via %s", got)
			}
		})
	}
}

// The same router renewing, and a release from anyone, are not contests: no probe, as before.
func TestRenewalByTheSameRouterIsNotContested(t *testing.T) {
	k := newKernel()
	r := newRoutes()
	r.install, r.conflict = k.install, func(netip.Prefix) error { return nil }
	r.probe = func(string, string) (bool, error) { t.Error("probed for a renewal by the holder"); return true, nil }
	p := pfx("2001:db8:100::/56")
	for i := 0; i < 3; i++ {
		if err := r.set("r1", p, adr("fe80::1"), "lan1", 3600, 8); err != nil {
			t.Fatal(err)
		}
	}
	r.wg.Wait()
	if err := r.set("r1", p, adr("fe80::1"), "lan1", 0, 8); err != nil || k.list() != "" {
		t.Errorf("a release left %q (%v)", k.list(), err)
	}
}

// A flood of contesting Replies starts one probe, not one each.
func TestContestedDelegationProbesOnce(t *testing.T) {
	k := newKernel()
	r := newRoutes()
	r.install, r.conflict = k.install, func(netip.Prefix) error { return nil }
	gate := make(chan struct{})
	var mu sync.Mutex
	n := 0
	r.probe = func(string, string) (bool, error) {
		mu.Lock()
		n++
		mu.Unlock()
		<-gate
		return true, nil
	}
	p := pfx("2001:db8:100::/56")
	r.set("r1", p, adr("fe80::1"), "lan1", 3600, 8)
	for i := 0; i < 50; i++ {
		r.set("r1", p, adr("fe80::bad"), "lan1", 3600, 8)
	}
	close(gate)
	r.wg.Wait()
	if n != 1 {
		t.Errorf("%d probes for 50 contesting replies", n)
	}
}
