//go:build linux

package netdev

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
)

// What killNATedTo costs on a table of N flows, where a quarter are source-NATed to the
// withdrawn address, a quarter to another, and half are not NATed (local and forwarded). It needs
// CAP_NET_ADMIN over a network namespace of its own, so it runs under `unshare -Urn` on a built
// test binary, and only when FLINTWALL_CT_FLOWS is set:
//
//	go test -c -o netdev.test ./internal/recon/netdev
//	FLINTWALL_CT_FLOWS=200000 unshare -Urn ./netdev.test -test.run TestKillNATedToCost -test.v
func TestKillNATedToCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FLINTWALL_CT_FLOWS"))
	if n == 0 {
		t.Skip("FLINTWALL_CT_FLOWS is not set")
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Skipf("no conntrack here: %v", err)
	}
	defer c.Close()
	c.Flush()
	target := netip.MustParseAddr("192.0.2.10")
	other := netip.MustParseAddr("198.51.100.10")
	target6 := netip.MustParseAddr("2001:db8::10")
	t0 := time.Now()
	made, want := 0, 0
	for i := 0; i < n; i++ {
		var f conntrack.Flow
		status := conntrack.Status(0)
		var src, dst netip.Addr
		switch i % 4 {
		case 0: // NATed to the target, IPv4 (and every fifth, IPv6)
			status = conntrack.StatusSrcNAT
			src, dst = target, netip.AddrFrom4([4]byte{203, 0, 113, byte(i >> 8)})
			if i%20 == 0 {
				src, dst = target6, netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff::%x:%x", i>>16, i&0xffff))
			}
			want++
		case 1: // NATed to another address
			status = conntrack.StatusSrcNAT
			src, dst = other, netip.AddrFrom4([4]byte{203, 0, 113, byte(i >> 8)})
		default: // not NATed
			src, dst = netip.AddrFrom4([4]byte{10, 0, byte(i >> 16), byte(i >> 8)}), netip.AddrFrom4([4]byte{203, 0, 113, byte(i >> 8)})
		}
		sp, dp := uint16(1024+i%60000), uint16(1+i/60000%60000)
		f = conntrack.NewFlow(6, status, src, dst, sp, dp, 600, 0)
		if status != 0 {
			// A source-NATed flow: the inside host's address goes out, the reply comes back to src.
			inside := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
			if src.Is6() {
				inside = netip.MustParseAddr(fmt.Sprintf("fd00::%x:%x", i>>16, i&0xffff))
			}
			f.TupleOrig.IP.SourceAddress = inside
			f.Status = status | conntrack.StatusSrcNATDone | conntrack.StatusConfirmed | conntrack.StatusSeenReply
		}
		if err := c.Create(f); err != nil {
			t.Logf("created %d flows, then: %v", made, err)
			break
		}
		made++
	}
	t.Logf("made %d flows in %v (%d should go)", made, time.Since(t0).Round(time.Millisecond), want)
	t1 := time.Now()
	flows, err := c.Dump(nil)
	t.Logf("dump of everything: %d flows in %v, err %v", len(flows), time.Since(t1).Round(time.Millisecond), err)
	nat := 0
	for _, f := range flows {
		if f.Status.SrcNAT() {
			nat++
		}
	}
	t.Logf("the kernel reports %d of them source-NATed", nat)
	t1 = time.Now()
	fv4, err := c.DumpFilter(conntrack.NewFilter().Family(netfilter.ProtoIPv4), nil)
	t.Logf("dump filtered to IPv4 by the kernel: %d flows in %v, err %v", len(fv4), time.Since(t1).Round(time.Millisecond), err)
	// What the code does with the dump: pick the flows replying to a target, and delete each.
	t1 = time.Now()
	del := 0
	for _, f := range flows {
		if d := f.TupleReply.IP.DestinationAddress.Unmap(); d == target || d == target6 {
			if err := c.Delete(f); err == nil {
				del++
			}
		}
	}
	el := time.Since(t1)
	t.Logf("one delete per matching flow: %d deleted in %v (%v each)", del, el.Round(time.Millisecond), (el / time.Duration(max(del, 1))).Round(time.Microsecond))
	left, _ := c.Dump(nil)
	t.Logf("%d flows left", len(left))
}
