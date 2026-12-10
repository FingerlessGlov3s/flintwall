package netdev

import (
	"net/netip"
	"runtime"
	"testing"
)

// A move back asks the kernel's routing about most of the table, and the answers were kept
// without end, with a map of its own for each pair of addresses. The cache has a limit; what it holds
// stays, and a key past it is looked up again.
func TestWayCacheIsBounded(t *testing.T) {
	for _, fam := range []struct {
		name string
		addr func(i int) netip.Addr
	}{
		{"IPv4", func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51 + byte(i>>16), byte(i >> 8), byte(i)}) }},
		{"IPv6", func(i int) netip.Addr {
			return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)})
		}},
	} {
		t.Run(fam.name, func(t *testing.T) {
			c := newWayCache(100)
			dst := fam.addr(1 << 20)
			for i := 0; i < 1000; i++ {
				c.keep(wayKey{fam.addr(i), dst, 7}, wayAnswer{dev: "wan1", ok: true})
				c.keepSource(fam.addr(i), wayIn{dev: "lan0"})
			}
			if len(c.seen) != 100 || len(c.iif) != 100 {
				t.Fatalf("held %d answers and %d sources, want 100 each", len(c.seen), len(c.iif))
			}
			if c.drops.Count() != 1800 {
				t.Errorf("turned away %d, want 1800", c.drops.Count())
			}
			// Controls: the first keys, heard first, are still there and give their answer; a key past
			// the limit is not held; the key's mark is part of it.
			if a, ok := c.answer(wayKey{fam.addr(0), dst, 7}); !ok || a.dev != "wan1" {
				t.Errorf("the first answer is gone: %v %v", a, ok)
			}
			if _, ok := c.answer(wayKey{fam.addr(500), dst, 7}); ok {
				t.Error("a key past the limit is held")
			}
			if _, ok := c.answer(wayKey{fam.addr(0), dst, 8}); ok {
				t.Error("another mark shares an answer")
			}
			// A key already held is still updated when the table is full.
			c.keep(wayKey{fam.addr(0), dst, 7}, wayAnswer{dev: "wan2", ok: true})
			if a, _ := c.answer(wayKey{fam.addr(0), dst, 7}); a.dev != "wan2" {
				t.Errorf("a held key wasn't updated: %v", a)
			}
		})
	}
}

// The memory of a full cache is a fixed amount whatever the flow count, and a flat key takes no inner map.
func TestWayCacheMemoryDoesNotGrowWithFlows(t *testing.T) {
	use := func(n int) uint64 {
		var m1, m2 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m1)
		c := newWayCache(maxWayCache)
		for i := 0; i < n; i++ {
			a := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
			c.keep(wayKey{a, a, 1}, wayAnswer{dev: "wan1", ok: true})
		}
		runtime.ReadMemStats(&m2)
		runtime.KeepAlive(c)
		return m2.TotalAlloc - m1.TotalAlloc
	}
	small, big := use(maxWayCache), use(maxWayCache*16)
	if big > small*3 {
		t.Errorf("16 times the flows allocated %.1f times the bytes", float64(big)/float64(small))
	}
}
