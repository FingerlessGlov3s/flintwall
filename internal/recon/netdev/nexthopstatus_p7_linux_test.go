package netdev

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A listing of nexthop rows reads the kernel once, not once a row, and answers each row as the row
// asked alone does. The expected kind comes from which ids the fake kernel holds, not from the code under test.
// Both families: gateways alternate between IPv4 and IPv6. The control: a row asked alone reads once.
func TestNexthopListingReadsTheKernelOnce(t *testing.T) {
	const n = 40
	links := map[string]LinkInfo{"fw0": {Index: 5, Name: "fw0", Kind: "dummy", MTU: 1500, Up: true, Running: true, Carrier: true}}
	kernel := map[uint32]KernelNexthop{}
	for i := 0; i < n; i += 2 { // the even ones are in the kernel
		gw := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))
		if i%4 == 2 {
			gw = netip.MustParseAddr(fmt.Sprintf("2001:db8:1::%x", i+1))
		}
		kernel[uint32(100+i)] = KernelNexthop{ID: uint32(100 + i), Gateway: gw, Dev: "fw0"}
	}
	old := statusKernel
	t.Cleanup(func() { statusKernel = old })
	statusKernel.links = func() (map[string]LinkInfo, error) { return links, nil }
	statusKernel.nexthops = func(map[string]LinkInfo, bool) (map[uint32]KernelNexthop, error) { return kernel, nil }
	statusKernel.addrs = func(map[string]LinkInfo) (map[string]AddrInfo, error) { return map[string]AddrInfo{}, nil }

	set, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var nh *Nexthops
	for _, s := range set.Subsystems {
		if v, ok := s.(*Nexthops); ok {
			nh = v
		}
	}
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for i := 0; i < n; i++ {
			gw := fmt.Sprintf("192.0.2.%d", i+1)
			if i%4 == 2 || i%4 == 3 {
				gw = fmt.Sprintf("2001:db8:1::%x", i+1)
			}
			b.Put("/routing/nexthop", row(t, o["/routing/nexthop"], fmt.Sprintf("01J%023d", i), map[string]any{"name": fmt.Sprintf("nh%d", i), "nexthop-id": 100 + i, "interface": "fw0", "gateway": gw}))
		}
	})
	rows := e.Rows("/routing/nexthop")
	if len(rows) != n {
		t.Fatalf("%d rows", len(rows))
	}
	statusReads.nexthops.Store(0)
	got := nh.StatusRows(t.Context(), "/routing/nexthop", rows)
	if r := statusReads.nexthops.Load(); r != 1 {
		t.Errorf("a listing of %d rows read the kernel %d times, want once", n, r)
	}
	statusReads.nexthops.Store(0)
	for i, r := range rows {
		alone, err := nh.Status(t.Context(), r)
		if err != nil || got[i].Err != nil {
			t.Fatalf("row %d: alone %v, listing %v", i, err, got[i].Err)
		}
		if !reflect.DeepEqual(alone, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, alone)
		}
		// Independent of the code: the ids the fake kernel holds.
		id := uint32(100 + i)
		_, held := kernel[id]
		if kind := got[i].Status["kind"]; held != (kind == "gateway") {
			t.Errorf("row %d (id %d): held by the kernel %v, kind %q", i, id, held, kind)
		}
	}
	if r := statusReads.nexthops.Load(); r != n {
		t.Errorf("control: %d rows asked alone read the kernel %d times, want %d", n, r, n)
	}
}
