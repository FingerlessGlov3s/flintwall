package netdev

import (
	"fmt"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// recordKernel is a Kernel whose record holds a box's worth of state: naddr addresses, nroute
// routes, nlink interface names with carrier times. The directory is the benchmark's own, so the
// cost of the write includes the file sync; run it on the disk the state really lives on.
func recordKernel(tb testing.TB, naddr, nroute, nlink int) *Kernel {
	tb.Helper()
	dir, err := store.OpenDir(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	k := &Kernel{dir: dir, now: func() time.Time { return baseTime }}
	k.init()
	for i := 0; i < naddr; i++ {
		k.st.Addrs[fmt.Sprintf("eth%d|2001:db8:%x::%x/64", i%64, i/64, i)] = OwnedAddr{Preferred: 3600, Valid: 7200, At: baseTime, Boot: "boot-0001"}
	}
	for i := 0; i < nroute; i++ {
		k.st.Routes[fmt.Sprintf("main|10.%d.%d.0/24|metric 32|oif eth%d", i>>8, i&255, i%64)] = true
	}
	for i := 0; i < nlink; i++ {
		n := fmt.Sprintf("veth%05d", i)
		k.st.LinkUp[n], k.st.LinkDown[n] = baseTime, baseTime
		k.st.Baselines[n] = Counters{RxBytes: uint64(i)}
	}
	return k
}

// BenchmarkRecordUpdate is one change to the record: what each owned address or route, and each
// carrier flip, costs today.
func BenchmarkRecordUpdate(b *testing.B) {
	for _, c := range []struct{ addr, route, link int }{{100, 100, 20}, {3000, 3000, 200}, {3000, 3000, 20000}} {
		k := recordKernel(b, c.addr, c.route, c.link)
		b.Run(fmt.Sprintf("%da_%dr_%dl/changed", c.addr, c.route, c.link), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if err := k.update(func(st *record) { st.LinkUp["eth0"] = baseTime.Add(time.Duration(i) * time.Second) }); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("%da_%dr_%dl/same", c.addr, c.route, c.link), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if err := k.update(func(st *record) { st.LinkUp["eth1"] = baseTime }); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkRecordApply is a full apply of 1000 addresses: one record write per owned address.
func BenchmarkRecordApply(b *testing.B) {
	k := recordKernel(b, 3000, 3000, 200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < 1000; j++ {
			key := fmt.Sprintf("eth%d|2001:db8:%x::%x/64", j%64, j/64, j)
			if err := k.update(func(st *record) {
				st.Addrs[key] = OwnedAddr{Preferred: 3600, Valid: 7200, At: baseTime, Boot: "boot-0001"}
			}); err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkRecordApplyBatched is the same 1000 addresses as BenchmarkRecordApply, as Addresses.Apply
// now records them: in one write before the first is sent.
func BenchmarkRecordApplyBatched(b *testing.B) {
	k := recordKernel(b, 3000, 3000, 200)
	want := map[string]OwnedAddr{}
	for j := 0; j < 1000; j++ {
		want[fmt.Sprintf("eth%d|2001:db8:%x::%x/64", j%64, j/64, j)] = OwnedAddr{Preferred: 3600, Valid: 7200, At: baseTime, Boot: "boot-0001"}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for key, o := range want {
			o.At = baseTime.Add(time.Duration(i) * time.Second) // a finite lifetime, so every pass writes
			want[key] = o
		}
		if err := k.ownAddrs(want); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRecordEnsuredRoutes is a full apply that ensures 1000 routes already on record and
// already in the kernel: one write each before, none now.
func BenchmarkRecordEnsuredRoutes(b *testing.B) {
	k := recordKernel(b, 3000, 3000, 200)
	keys := make([]string, 0, 1000)
	for key := range k.st.Routes {
		if len(keys) < 1000 {
			keys = append(keys, key)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, key := range keys {
			if err := k.ownRoute(key); err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkRecordCarrierFlaps is 1000 carrier flips on a box that has 20,000 interface names on
// record, as the event loop does them.
func BenchmarkRecordCarrierFlaps(b *testing.B) {
	k := recordKernel(b, 3000, 3000, 20000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < 1000; j++ {
			k.carrierSeen("eth0", j%2 == 0, baseTime)
		}
	}
}
