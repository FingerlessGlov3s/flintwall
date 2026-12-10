package commit_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// How long the hourly Housekeep holds the commit lock with a full history, and so how long
// a reconcile pass waits behind it. Run with FLINTWALL_MEASURE=1; FLINTWALL_MEASURE_REVS revisions
// (default 2000, the retention), FLINTWALL_MEASURE_ROWS rows in each (default 200).
func TestMeasureHousekeepLock(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("a measurement: set FLINTWALL_MEASURE=1")
	}
	revs, rows := 2000, 200
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_MEASURE_REVS")); err == nil && v > 0 {
		revs = v
	}
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_MEASURE_ROWS")); err == nil && v > 0 {
		rows = v
	}
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	for i := 0; i < rows; i++ {
		b.Add(root, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i), "alias": "a link with a comment to give it some size"})
	}
	b.MustApply(root, c)
	t0 := time.Now()
	for i := 1; i < revs; i++ {
		c := b.Candidate(root)
		b.Set(root, c, fake.Link.Path, "l0", testbox.F{"alias": "change " + strconv.Itoa(i)})
		b.MustApply(root, c)
	}
	t.Logf("%d revisions of %d rows made in %v", revs, rows, time.Since(t0))
	ctx := context.Background()
	for run := 1; run <= 2; run++ {
		done := make(chan time.Duration)
		go func() {
			time.Sleep(5 * time.Millisecond)
			t1 := time.Now()
			if _, err := b.Engine.Reconcile(ctx, "measure"); err != nil {
				panic(err)
			}
			done <- time.Since(t1)
		}()
		t1 := time.Now()
		if err := b.Engine.Housekeep(ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
		took := time.Since(t1)
		t.Logf("Housekeep run %d: %v; a reconcile started 5 ms in took %v", run, took, <-done)
	}
}

// Housekeep decodes the retained revisions before it takes the commit lock, and keeps what it
// read, so under the lock it decodes none: a commit made since is read in the unlocked pass too. The
// hourly pass held commits and reconcile passes for 1.03 s at 2000 revisions of 200 rows before.
// What it keeps is still right: TestHousekeepPrunesHistoryAndSecrets and
// TestHousekeepKeepsWhatCandidatesAndGuardsNeed.
func TestHousekeepDecodesNothingUnderTheLock(t *testing.T) {
	locked := 0
	b := testbox.New(t, func(o *commit.Options) {
		o.Probe = func(p string) {
			if strings.HasSuffix(p, "housekeep:decode-locked") {
				locked++
			}
		}
	})
	root := testbox.Admin("root")
	b.Base(root)
	for i := 0; i < 5; i++ {
		c := b.Candidate(root)
		b.Set(root, c, fake.Link.Path, "wan0", testbox.F{"alias": "change " + strconv.Itoa(i)})
		b.MustApply(root, c)
	}
	for run := 0; run < 2; run++ {
		if err := b.Engine.Housekeep(context.Background(), time.Hour); err != nil {
			t.Fatal(err)
		}
		c := b.Candidate(root)
		b.Set(root, c, fake.Link.Path, "wan0", testbox.F{"alias": "after " + strconv.Itoa(run)})
		b.MustApply(root, c)
	}
	if locked != 0 {
		t.Errorf("Housekeep decoded %d revisions under the commit lock", locked)
	}
}
