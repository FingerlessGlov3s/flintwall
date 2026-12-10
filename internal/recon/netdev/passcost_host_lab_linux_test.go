//go:build linux

package netdev

import (
	"context"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"flintwall.org/flintwall/internal/testenv"
)

// On real hardware: what reading every driver setting of each real port costs, in the
// box's own namespace, against its real NICs. It only reads: no link, address or setting is
// changed, so it can run beside the core. The time of readEth for each Ethernet port, then of
// Links.Actual with all of them, which a pass calls twice (Actual and Verify). Run as root:
//
//	FLINTWALL_MEASURE_HOST=1 ./netdev.test -test.run TestPassReadCostHost -test.v
func TestPassReadCostHost(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE_HOST") != "1" {
		t.Skip("FLINTWALL_MEASURE_HOST is not set")
	}
	testenv.NeedRoot(t, "to read every driver setting")
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	var ports []string
	for _, l := range links {
		if l.Type() == "device" && l.Attrs().EncapType == "ether" {
			ports = append(ports, l.Attrs().Name)
		}
	}
	sort.Strings(ports)
	if len(ports) == 0 {
		t.Fatal("no Ethernet port to read")
	}
	const reps = 20
	var total time.Duration
	for _, p := range ports {
		if _, err := readEth(p); err != nil {
			t.Logf("MEASURE readEth %-8s refused: %v", p, err)
			continue
		}
		t0 := time.Now()
		for i := 0; i < reps; i++ {
			_, _ = readEth(p)
		}
		d := time.Since(t0) / reps
		total += d
		t.Logf("MEASURE readEth %-8s %v per call", p, d)
	}
	t.Logf("MEASURE readEth, all %d ports  %v per pass read, %v for Actual and Verify", len(ports), total, 2*total)

	_, _, set := freshKernel(t, t.TempDir())
	ctx := context.Background()
	for _, s := range set.Subsystems {
		if x, ok := s.(*Links); ok {
			if _, err := x.Actual(ctx); err != nil {
				t.Fatal(err)
			}
			t0 := time.Now()
			for i := 0; i < reps; i++ {
				_, _ = x.Actual(ctx)
			}
			t.Logf("MEASURE Links.Actual        %v per call (%d interfaces)", time.Since(t0)/reps, len(links))
		}
	}
}
