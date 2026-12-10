package api_test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
)

// Measurement, run by hand: FW_MEASURE=1 go test -run TestMeasureStatusListing.
func TestMeasureStatusListing(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("measurement, set FW_MEASURE=1")
	}
	b := newBox(t)
	root := b.Session("root")
	cm := b.Candidate(root)
	const n = 1000
	for i := 1; i <= n; i++ {
		b.Add(root, cm, "/test/link", map[string]any{"name": "n" + strconv.Itoa(i)})
	}
	b.MustApply(root, cm)
	_, cfg := b.Engine.Running()
	rows := cfg.Rows("/test/link")

	t0 := time.Now()
	for _, r := range rows {
		if _, err := b.Engine.RowStatus(context.Background(), commit.SystemReader, "/test/link", r.ID); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("engine, a row at a time: %d rows in %v", len(rows), time.Since(t0))

	t0 = time.Now()
	for _, r := range rows {
		if res := b.call("GET", "/rest/test/link/"+r.ID+"/status", nil, nil); res.status != 200 {
			t.Fatalf("%d %s", res.status, res.body)
		}
	}
	t.Logf("REST, a request a row: %d rows in %v", len(rows), time.Since(t0))

	t0 = time.Now()
	if _, err := b.Engine.StatusRows(context.Background(), commit.SystemReader, "/test/link"); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine, one listing: %d rows in %v", len(rows), time.Since(t0))

	t0 = time.Now()
	if res := b.call("GET", "/rest/test/link?view=status", nil, nil); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	t.Logf("REST, one listing: %d rows in %v", len(rows), time.Since(t0))
}
