package commit_test

import (
	"context"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// Measured with allocations (a time on a shared box is noise). Reading the status of one
// row resolved the secret names of every row of the config each time: 627 allocations a read at 600
// rows, one more for each row. With the resolved config kept per config a read is about 25 and does
// not grow. The bound is between the two, so the old cost fails it; the control is the read itself,
// which must still find the row and answer.
func TestRowStatusCostDoesNotGrowWithRows(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	cm := b.Candidate(root)
	const n = 300
	for i := 1; i <= n; i++ {
		b.Add(root, cm, "/test/link", F{"name": "n" + strconv.Itoa(i)})
	}
	b.MustApply(root, cm)
	var last map[string]any
	allocs := testing.AllocsPerRun(20, func() {
		var err error
		if last, err = b.Engine.RowStatus(context.Background(), commit.SystemReader, "/test/link", "n"+strconv.Itoa(n/2)); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("%.0f allocations per status read at %d rows", allocs, n)
	if allocs > 100 {
		t.Errorf("a status read at %d rows allocates %.0f times, want under 100: it grows with the rows", n, allocs)
	}
	if last == nil {
		t.Error("the status read answered nothing")
	}
}
