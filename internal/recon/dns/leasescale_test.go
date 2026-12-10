package dns

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

func scaleLeases(n int) []dhcpd.Lease {
	out := make([]dhcpd.Lease, 0, n)
	for i := 0; i < n; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
		mac := fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", byte(i>>24), byte(i>>16), byte(i>>8), byte(i))
		l := lease4(a, mac, "host"+strconv.Itoa(i))
		l.Start = tNow.Add(-time.Duration(i%3000) * time.Second)
		out = append(out, l)
	}
	return out
}

func scaleConfig(t testing.TB, statics int) (rows map[string][]map[string]any) {
	rows = lanRows(map[string]any{"address": "10.0.0.0/8"}, nil)
	for s := 0; s < statics; s++ {
		i := s * 7
		mac := fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", byte(i>>24), byte(i>>16), byte(i>>8), byte(i))
		rows[dhcpsrv.LeasePath] = append(rows[dhcpsrv.LeasePath], map[string]any{"server": "lan", "mac-address": mac,
			"address": netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "host-name": "res" + strconv.Itoa(s)})
	}
	return rows
}

// TestMeasureLeaseNames is the pass's cost at 100,000 DHCPv4 leases, with FW_MEASURE=names. One
// pass, the time and what it allocated, for 0 and 500 static leases.
func TestMeasureLeaseNames(t *testing.T) {
	if os.Getenv("FW_MEASURE") != "names" {
		t.Skip("set FW_MEASURE=names")
	}
	leases := scaleLeases(100000)
	for _, statics := range []int{0, 500} {
		e := effOf(t, scaleConfig(t, statics))
		in := make([]dhcpd.Lease, len(leases))
		copy(in, leases)
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		start := time.Now()
		lf := compute(nameInputs{E: e, Leases: in, Sources: newSourceTracker(""), Now: tNow})
		took := time.Since(start)
		runtime.ReadMemStats(&b)
		t.Logf("%d statics: %v, %d MiB allocated, %d bytes of records, %d names", statics, took, (b.TotalAlloc-a.TotalAlloc)>>20, len(lf.Text), len(lf.State.Leases))
	}
}
