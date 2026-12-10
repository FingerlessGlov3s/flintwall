package netdev

import (
	"fmt"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/state"
)

// synthTable is n routes as a dump gives them, in documentation-adjacent generated space: IPv4 in
// 10.0.0.0/8 (private), IPv6 inside 2001:db8::/32. The first 65536 are /24 (/48) and the rest are
// host-sized, the shape of a table that is mostly longer prefixes.
func synthTable(n int, v6 bool, proto uint8) [][]byte {
	gw4, gw6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:ffff::1")
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		var r synth
		if v6 {
			a := [16]byte{0x20, 0x01, 0x0d, 0xb8}
			bits := 48
			if i < 65536 {
				a[4], a[5] = byte(i>>8), byte(i)
			} else {
				j := i - 65536
				a[4], a[5], a[6], bits = byte(0x80+(j>>16)), byte(j>>8), byte(j), 64
			}
			r = synth{table: 254, proto: proto, dst: netip.PrefixFrom(netip.AddrFrom16(a), bits), metric: 1024, gw: gw6, oif: 3}
		} else {
			a := [4]byte{10, byte(i >> 8), byte(i), 0}
			bits := 24
			if i >= 65536 {
				j := i - 65536
				a, bits = [4]byte{byte(11 + (j >> 16)), byte(j >> 8), byte(j), 1}, 32
			}
			r = synth{table: 254, proto: proto, dst: netip.PrefixFrom(netip.AddrFrom4(a), bits), metric: 32, gw: gw4, oif: 3}
		}
		out[i] = r.bytes()
	}
	return out
}

// BenchmarkRoutesDump is the CPU a read of the kernel's routes costs once the dump has arrived: what
// Actual does with each message (parse, key, index), and what refreshDefaults does now.
func BenchmarkRoutesDump(b *testing.B) {
	byIndex := map[int]string{3: "d0"}
	for _, fam := range []struct {
		name string
		v6   bool
		af   int
	}{{"v4", false, unix.AF_INET}, {"v6", true, unix.AF_INET6}} {
		for _, n := range []int{100_000, 500_000} {
			msgs := synthTable(n, fam.v6, protoBird)
			b.Run(fmt.Sprintf("%s/%dk/actual", fam.name, n/1000), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					list := appendKeyed(nil, parseRoutes(msgs, fam.af, byIndex, nil))
					if got := len(indexRoutes(list)); got != n {
						b.Fatalf("%d routes indexed, want %d", got, n)
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(n), "ns/route")
			})
			b.Run(fmt.Sprintf("%s/%dk/defaults-only", fam.name, n/1000), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if got := len(parseRoutes(msgs, fam.af, byIndex, defaultRouteMsg)); got != 0 {
						b.Fatalf("%d defaults in a table with none", got)
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(n), "ns/route")
			})
		}
	}
}

// BenchmarkRouteEvents is the route watcher's cost per event for BIRD churn, nobody else's routes.
// "everything-counts" is the old behaviour (no set yet: each event is sent on), "filtered" is the
// event path with the core's managed keys known.
func BenchmarkRouteEvents(b *testing.B) {
	msgs := synthTable(4096, false, protoBird)
	msgs6 := synthTable(4096, true, protoBird)
	var batch []syscall.NetlinkMessage
	for i := range msgs {
		batch = append(batch,
			syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: msgs[i]},
			syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_DELROUTE}, Data: msgs6[i]})
	}
	for _, mode := range []string{"everything-counts", "filtered"} {
		b.Run(mode, func(b *testing.B) {
			k := &Kernel{}
			if mode == "filtered" {
				k.routeEv.setManaged([]RouteSpec{{Key: "198.51.100.0/24 table 254 metric 20"}}, nil)
			}
			sent := 0
			send := func(state.Change) { sent++ }
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				j := i % len(batch)
				k.handleRouteMsgs(batch[j:j+1], send)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N), "ns/event")
			b.ReportMetric(float64(sent)/float64(b.N), "sends/event")
		})
	}
}
