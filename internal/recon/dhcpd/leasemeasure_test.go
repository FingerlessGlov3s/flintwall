package dhcpd

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"
)

// The before and after numbers of A-1359: the memory and CPU of a
// resync and of an event burst at 100,000 leases. It runs only when FW_MEASURE is set, one scenario
// per process so the heap starts clean: FW_MEASURE=resync or FW_MEASURE=events. The same file, with
// measureRead and waitIdle written for the code before the change, was run on that code.

type meter struct {
	cpu0     float64
	start    time.Time
	base     uint64
	alloc0   uint64
	peak     atomic.Uint64
	end      time.Time // when the work ended, if not now
	stop     chan struct{}
	finished chan struct{}
}

func cpuSeconds() float64 {
	s := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}, {Name: "/cpu/classes/idle:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64() - s[1].Value.Float64()
}

func startMeter() *meter {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m := &meter{cpu0: cpuSeconds(), start: time.Now(), base: ms.HeapAlloc, alloc0: ms.TotalAlloc, stop: make(chan struct{}), finished: make(chan struct{})}
	m.peak.Store(ms.HeapAlloc)
	go func() {
		defer close(m.finished)
		for {
			select {
			case <-m.stop:
				return
			case <-time.After(2 * time.Millisecond):
				var s runtime.MemStats
				runtime.ReadMemStats(&s)
				if s.HeapAlloc > m.peak.Load() {
					m.peak.Store(s.HeapAlloc)
				}
			}
		}
	}()
	return m
}

func (m *meter) elapsed() time.Duration {
	if !m.end.IsZero() {
		return m.end.Sub(m.start)
	}
	return time.Since(m.start)
}

func (m *meter) report(tb testing.TB, what string) {
	close(m.stop)
	<-m.finished
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	tb.Logf("MEASURE %s: wall %.2f s, cpu %.2f s, peak heap above start %.0f MB, allocated %.0f MB", what, m.elapsed().Seconds(), cpuSeconds()-m.cpu0,
		float64(m.peak.Load()-m.base)/1e6, float64(ms.TotalAlloc-m.alloc0)/1e6)
}

func TestMeasureLeaseScale(t *testing.T) {
	what := os.Getenv("FW_MEASURE")
	if what == "" {
		t.Skip("set FW_MEASURE=resync or events")
	}
	const n = 100_000
	serverOf := func(f int, sub uint32) string {
		if f == 6 {
			return fmt.Sprintf("dhcp6-%d", sub-1)
		}
		return fmt.Sprintf("dhcp%d", sub-1)
	}
	switch what {
	case "resync":
		// The 15 second resync, Kea's store unchanged since the table last read it: 50,000 leases of each
		// family read into a full table.
		l4, l6 := scaleKea4(n/2), scaleKea6(n/2)
		sock4, sock6 := measureSock(t, l4, nil), measureSock(t, nil, l6)
		tb, _ := scaleTable(t, n)
		tb.saveEvery = time.Hour
		l4, l6 = nil, nil
		m := startMeter()
		for fam, sock := range map[int]string{4: sock4, 6: sock6} {
			if err := measureRead(context.Background(), tb, sock, fam, serverOf); err != nil {
				t.Fatal(err)
			}
		}
		m.report(t, "resync of 100,000 leases (50,000 of each family), table already full")
		if got := len(tb.All()); got != n {
			t.Fatalf("%d leases after the read", got)
		}
	case "events":
		// 100 renewals, as fast as the hook delivers them, into a full table with aliases and routes
		// following: until the last event has been followed.
		e := scaleEffective(t, scaleStatics)
		s := &Subsystem{aliasEntries: map[string]bool{}, followKick: make(chan struct{}, 1)}
		s.leases, _ = scaleTable(t, n)
		s.leases.saveEvery = time.Hour
		s.leases.emit = s.emit
		s.routes = newPDRoutes(nil)
		s.o.Aliases = &countSink{}
		s.env = envFor(e)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startWorker(ctx, s)
		s.follow()
		now := time.Unix(1_700_000_000, 0).UTC()
		m := startMeter()
		for i := 0; i < 100; i++ {
			at := now.Add(time.Duration(i+1) * time.Second)
			s.leases.apply(renewMsg4(i, at), func(f int, sub uint32) string { return fmt.Sprintf("dhcp%d", sub-1) })
		}
		m.end = waitIdle(s)
		m.report(t, "100 renewals at 100,000 leases, until followed")
	}
}
