package ifcache

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCacheListsOnceASecond(t *testing.T) {
	lists, reads := 0, 0
	kernel := []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}
	c := &Cache{
		List: func() ([]net.Interface, error) {
			lists++
			return []net.Interface{{Index: 2, Name: "wan"}, {Index: 3, Name: "lan"}}, nil
		},
		Addrs: func(net.Interface) ([]net.Addr, error) { reads++; return kernel, nil },
	}
	t0 := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	own, other := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
	for i := 0; i < 1000; i++ {
		now := t0.Add(time.Duration(i) * time.Millisecond)
		if n, ok := c.Name(2, now); !ok || n != "wan" {
			t.Fatalf("name %q %v", n, ok)
		}
		if !c.Own(2, own, now) || c.Own(2, other, now) {
			t.Fatal("own address wrong")
		}
	}
	if lists != 1 || reads != 1 {
		t.Errorf("1000 packets in one second: %d lists and %d address reads, want 1 and 1", lists, reads)
	}
	// Control: a second later it reads again, and sees a changed address.
	kernel = []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::2"), Mask: net.CIDRMask(64, 128)}}
	later := t0.Add(1500 * time.Millisecond)
	if c.Own(2, own, later) || !c.Own(2, other, later) {
		t.Error("after a second the cache still held the old addresses")
	}
	if lists != 2 || reads != 2 {
		t.Errorf("after a second: %d lists, %d reads", lists, reads)
	}
	if _, ok := c.Name(9, later); ok || c.Own(9, own, later) {
		t.Error("an unknown interface")
	}
}
