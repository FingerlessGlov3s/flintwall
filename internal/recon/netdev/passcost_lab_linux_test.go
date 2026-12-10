//go:build linux

package netdev

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/ifcache"
)

// What a pass's reads cost on a box with many interfaces. It makes N VLANs
// and N/10 veth pairs in a namespace of its own, and prints the time of each read. Set
// FLINTWALL_MEASURE_IFACES=500 and run it as root:
//
//	FLINTWALL_MEASURE_IFACES=500 ./netdev.test -test.run TestPassReadCost -test.v
func TestPassReadCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FLINTWALL_MEASURE_IFACES"))
	if n == 0 {
		t.Skip("FLINTWALL_MEASURE_IFACES is not set")
	}
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "add", "base0", "type", "dummy")
	ip("link", "set", "base0", "up")
	for i := 0; i < n; i++ {
		ip("link", "add", "link", "base0", "name", fmt.Sprintf("v%d", i), "type", "vlan", "id", strconv.Itoa(100+i))
		ip("addr", "add", fmt.Sprintf("10.%d.%d.1/24", i>>8, i&255), "dev", fmt.Sprintf("v%d", i))
		ip("-6", "addr", "add", fmt.Sprintf("2001:db8:%x::1/64", i), "dev", fmt.Sprintf("v%d", i), "nodad")
	}
	for i := 0; i < n/10; i++ {
		ip("link", "add", fmt.Sprintf("p%da", i), "type", "veth", "peer", "name", fmt.Sprintf("p%db", i))
	}
	_, _, set := freshKernel(t, t.TempDir())
	timeIt := func(name string, f func()) {
		f()
		t0 := time.Now()
		const reps = 5
		for i := 0; i < reps; i++ {
			f()
		}
		t.Logf("MEASURE %-22s %v per call (%d interfaces)", name, time.Since(t0)/reps, n+n/10+2)
	}
	ctx := context.Background()
	for _, s := range set.Subsystems {
		switch x := s.(type) {
		case *Links:
			timeIt("Links.Actual", func() { x.Actual(ctx) })
		case *SysctlIf:
			timeIt("SysctlIf.Actual", func() { x.Actual(ctx) })
		case *Forwarding:
			timeIt("Forwarding.Actual", func() { x.Actual(ctx) })
		}
	}
	// The router advertisement's own-address lookup, as each advertisement heard costs it.
	src := netip.MustParseAddr("fe80::1")
	idx := 0
	if ifi, err := net.InterfaceByName("v1"); err == nil {
		idx = ifi.Index
	}
	timeIt("own address, listed", func() {
		if ifi, err := net.InterfaceByIndex(idx); err == nil {
			ifi.Addrs()
		}
	})
	var cache ifcache.Cache
	now := time.Now()
	timeIt("own address, cached", func() { cache.Own(idx, src, now) })
	timeIt("net.Interfaces", func() { net.Interfaces() })
}
