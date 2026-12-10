package store

import (
	"encoding/json"
	"flintwall.org/flintwall/internal/schema"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Measurements: how long a full scan of the audit log or the commit log holds the lock an
// append needs. Run with FLINTWALL_MEASURE=1; sizes from FLINTWALL_MEASURE_AUDIT (entries) and
// FLINTWALL_MEASURE_LOG (revisions) and FLINTWALL_MEASURE_SNAP (snapshot bytes).
func measureN(t *testing.T, env string, def int) int {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("a measurement: set FLINTWALL_MEASURE=1")
	}
	if v, err := strconv.Atoi(os.Getenv(env)); err == nil && v > 0 {
		return v
	}
	return def
}

// appendWhile runs f, and meanwhile appends every millisecond, returning f's time and the longest
// an append waited.
func appendWhile(f func(), app func() error) (took, worst time.Duration, n int) {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			t0 := time.Now()
			if err := app(); err != nil {
				panic(err)
			}
			if d := time.Since(t0); d > worst {
				worst = d
			}
			n++
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(20 * time.Millisecond)
	t0 := time.Now()
	f()
	took = time.Since(t0)
	close(stop)
	wg.Wait()
	return took, worst, n
}

func TestMeasureAuditScanLock(t *testing.T) {
	n := measureN(t, "FLINTWALL_MEASURE_AUDIT", 200000)
	dir := t.TempDir()
	a, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	a.sync = func(*os.File) error { return nil } // filling only
	for i := 0; i < n; i++ {
		if err := a.Append(AuditEntry{Event: "config.set", User: "alice", Via: "api", Path: "/firewall/filter", Field: "comment",
			Old: "an old comment", New: "a new comment " + strconv.Itoa(i), Result: "success", Detail: "into candidate 01J0000000000000000000000"}); err != nil {
			t.Fatal(err)
		}
	}
	a.sync = (*os.File).Sync
	fi, _ := os.Stat(a.path)
	t.Logf("audit log: %d entries, %.1f MiB", n, float64(fi.Size())/(1<<20))
	app := func() error { return a.Append(AuditEntry{Event: "measure", Result: "success"}) }
	// The append alone, as the baseline.
	_, base, _ := appendWhile(func() { time.Sleep(200 * time.Millisecond) }, app)
	t.Logf("append alone: worst %v", base)
	took, worst, k := appendWhile(func() {
		if b, err := a.Verify(); err != nil || b != nil {
			panic(fmt.Sprint(b, err))
		}
	}, app)
	t.Logf("Verify: %v; appends meanwhile %d, worst wait %v", took, k, worst)
	took, worst, k = appendWhile(func() {
		if _, err := a.Read(0, 0); err != nil {
			panic(err)
		}
	}, app)
	t.Logf("Read(0,0): %v; appends meanwhile %d, worst wait %v", took, k, worst)
	took, worst, k = appendWhile(func() {
		if _, err := a.Read(int64(n-100), 100); err != nil {
			panic(err)
		}
	}, app)
	t.Logf("Read(last 100): %v; appends meanwhile %d, worst wait %v", took, k, worst)
}

func TestMeasureLogVerifyLock(t *testing.T) {
	n := measureN(t, "FLINTWALL_MEASURE_LOG", 2000)
	size := 50000
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_MEASURE_SNAP")); err == nil && v > 0 {
		size = v
	}
	l, err := OpenLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := json.Marshal(map[string]string{"pad": strings.Repeat("x", size)})
	for i := 0; i < n; i++ {
		rec := &Record{Snapshot: snap, Time: time.Now()}
		if err := l.Append(rec); err != nil {
			t.Fatal(err)
		}
		if err := l.SetOutcome(Outcome{Rev: rec.Rev, Status: Applied, Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("commit log: %d revisions of %d bytes", n, size)
	head := func() error { l.Head(); return nil }
	_, base, _ := appendWhile(func() { time.Sleep(200 * time.Millisecond) }, head)
	t.Logf("Head alone: worst %v", base)
	took, worst, k := appendWhile(func() {
		if b := l.Verify(); b != nil {
			panic(fmt.Sprint(b))
		}
	}, head)
	t.Logf("Verify: %v; Head calls meanwhile %d, worst wait %v", took, k, worst)
}

// Measurement: an unchanged Resolve and Commit, as every reconcile pass does. Run with
// FLINTWALL_MEASURE=1; owners from FLINTWALL_MEASURE_OWNERS (per pool), passes from
// FLINTWALL_MEASURE_PASSES.
func TestMeasureUnchangedAllocatorCommit(t *testing.T) {
	owners := measureN(t, "FLINTWALL_MEASURE_OWNERS", 200)
	passes := measureN(t, "FLINTWALL_MEASURE_PASSES", 200)
	d, err := OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	al, err := OpenAllocator(d)
	if err != nil {
		t.Fatal(err)
	}
	need := map[schema.PoolName][]string{}
	for name, pl := range schema.Pools {
		for i := 0; i < owners && uint32(i) < pl.Max-pl.Min+1; i++ {
			need[name] = append(need[name], fmt.Sprintf("%s-%d", name, i))
		}
	}
	first, err := al.Resolve(need)
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Commit(first); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < passes; i++ {
		p, err := al.Resolve(need)
		if err != nil {
			t.Fatal(err)
		}
		if err := al.Commit(p); err != nil {
			t.Fatal(err)
		}
	}
	total := time.Since(start)
	t.Logf("%d pools x %d owners: %d unchanged passes took %v (%v each)", len(schema.Pools), owners, passes, total, total/time.Duration(passes))
}
