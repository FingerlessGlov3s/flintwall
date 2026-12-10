package commit_test

import (
	"math/rand/v2"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// A candidate built one write at a time: each edit cloned the whole change set, saved the
// whole candidate and pushed a full copy on the undo stack, 200 deep. Rows are added one at a time
// and the time of each batch and the heap held by the candidate are read.
func TestCandidateScale(t *testing.T) {
	n := 1000
	if v, err := strconv.Atoi(os.Getenv("FW_SCALE_ROWS")); err == nil {
		n = v
	}
	b := testbox.New(t)
	root := b.Session("root")
	cm := b.Candidate(root)
	start := time.Now()
	last := start
	for i := 1; i <= n; i++ {
		b.Add(root, cm, "/test/link", F{"name": "n" + strconv.Itoa(i), "mtu": 1400 + i%100})
		if i%250 == 0 || i == n {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			t.Logf("%d rows: %s for the last batch, %d MB heap", i, time.Since(last).Round(time.Millisecond), m.HeapAlloc>>20)
			last = time.Now()
		}
	}
	t.Logf("%d rows added one at a time in %s", n, time.Since(start).Round(time.Millisecond))
}

// CAND-SCALE-2 (A-2752). Rows added one at a time to an ordered path, /test/policy, each placed by
// name: every other one after the row added before it, the rest before the first row; and after each
// add a row set by its name. Each edit names rows by their key and places a row in the path's order,
// the two edits that cost the size of the path before. The time of each batch is read.
func TestCandidateScaleOrdered(t *testing.T) {
	n := 1000
	if v, err := strconv.Atoi(os.Getenv("FW_SCALE_ROWS")); err == nil {
		n = v
	}
	b := testbox.New(t)
	root := b.Session("root")
	cm := b.Candidate(root)
	name := func(i int) string { return "p" + strconv.Itoa(i) }
	rnd := rand.New(rand.NewPCG(1, 2))
	// The time on a Windows box is mostly the fsync of each journal record and audit entry, so the bytes
	// allocated by each edit are read too: what an edit copies.
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	alloc := m.TotalAlloc
	start := time.Now()
	last := start
	for i := 1; i <= n; i++ {
		at := commit.Placement{}
		switch {
		case i > 1 && i%2 == 0:
			at.After = name(i - 1)
		case i > 1:
			at.Before = name(1)
		}
		if _, _, err := b.Engine.Add(root, cm, "/test/policy", F{"name": name(i), "action": "drop"}, at); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
		b.Set(root, cm, "/test/policy", name(rnd.IntN(i)+1), F{"source-range": "192.0.2.1-192.0.2." + strconv.Itoa(1+i%200)})
		if i%250 == 0 || i == n {
			runtime.ReadMemStats(&m)
			edits := 2 * (i - (i-1)/250*250)
			t.Logf("%d rows: %s for the last batch of adds and sets, %d bytes allocated an edit", i,
				time.Since(last).Round(time.Millisecond), (m.TotalAlloc-alloc)/uint64(edits))
			alloc = m.TotalAlloc
			last = time.Now()
		}
	}
	t.Logf("%d rows added and set by name one at a time in %s", n, time.Since(start).Round(time.Millisecond))
}

// The candidate's memory must follow its size, not its size times the undo depth: 1,000
// small rows added one at a time held 92 MB, nearly all of it 200 copies of the change set. The
// control is /undo, which still takes back the last edit (and /redo puts it back) with the steps
// kept as differences.
func TestCandidateMemoryDoesNotGrowWithUndoDepth(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	cm := b.Candidate(root)
	const n = 800
	for i := 1; i <= n; i++ {
		b.Add(root, cm, "/test/link", F{"name": "n" + strconv.Itoa(i), "mtu": 1400 + i%100})
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if mb := m.HeapAlloc >> 20; mb > 45 {
		t.Errorf("%d rows added one at a time hold %d MB, want under 45", n, mb)
	}
	info, err := b.Engine.Undo(root, cm, false)
	if err != nil || info.Pending != n-1 || info.Redo != 1 {
		t.Fatalf("undo: %+v, %v", info, err)
	}
	info, err = b.Engine.Undo(root, cm, true)
	if err != nil || info.Pending != n || info.Redo != 0 {
		t.Fatalf("redo: %+v, %v", info, err)
	}
}
