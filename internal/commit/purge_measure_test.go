package commit_test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// Measurement, run by hand: FW_MEASURE=1 go test -run TestMeasurePurgeHoldsCommits. A
// purge reads every retained revision; this times it, and a commit started while it runs.
func TestMeasurePurgeHoldsCommits(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("measurement, set FW_MEASURE=1")
	}
	const rows, commits = 2000, 200
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 5000 })
	root := b.Session("root")
	b.Base(root)
	c := b.Candidate(root)
	for i := 0; i < rows; i++ {
		b.Add(root, c, fake.Link.Path, testbox.F{"name": "l" + strconv.Itoa(i)})
	}
	b.Add(root, c, fake.Policy.Path, testbox.F{"name": "gone", "action": "drop"})
	b.MustApply(root, c)
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, fake.Policy.Path, "gone"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	for i := 0; i < commits; i++ {
		c := b.Candidate(root)
		b.Set(root, c, fake.Link.Path, "l0", testbox.F{"mtu": num(1300 + i)})
		b.MustApply(root, c)
	}
	b.Restart() // an empty revision cache, as a purge usually finds it
	root = b.Session("root")
	done := make(chan time.Duration)
	go func() {
		t0 := time.Now()
		b.Engine.RunAction(context.Background(), root, system.AllocationPath, "", "purge", map[string]any{"pool": "routing-mark"})
		done <- time.Since(t0)
	}()
	time.Sleep(50 * time.Millisecond)
	c = b.Candidate(root)
	b.Set(root, c, fake.Link.Path, "l1", testbox.F{"mtu": num(1400)})
	t0 := time.Now()
	b.MustApply(root, c)
	commitTook := time.Since(t0)
	purgeTook := <-done
	t.Logf("%d revisions of %d rows: purge %v; a commit started 50 ms into it took %v", commits+3, rows, purgeTook, commitTook)
}
