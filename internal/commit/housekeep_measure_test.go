package commit_test

import (
	"os"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// Measurement, run by hand: FW_MEASURE=1 go test -run TestMeasureFirstHousekeep. The
// first housekeeping pass after a start reads every retained revision; this times it.
func TestMeasureFirstHousekeep(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("measurement, set FW_MEASURE=1")
	}
	const rows, commits = 2000, 200
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 5000 })
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	for i := 0; i < rows; i++ {
		b.Add(a, c, fake.Link.Path, F{"name": "l" + strconv.Itoa(i)})
	}
	b.MustApply(a, c)
	for i := 0; i < commits; i++ {
		c := b.Candidate(a)
		b.Set(a, c, fake.Link.Path, "l0", F{"mtu": num(1300 + i)})
		b.MustApply(a, c)
	}
	b.Restart()
	t0 := time.Now()
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	first := time.Since(t0)
	t0 = time.Now()
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d revisions of %d rows: the first pass after a start %v, the next %v", commits+2, rows, first, time.Since(t0))
}
