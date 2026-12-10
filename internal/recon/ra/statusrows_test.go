package ra

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// ndRows is n interfaces advertising, every other one with a router lifetime of 0, which the
// commit checker warns about.
func ndRows(n int) []row {
	var rows []row
	for i := 0; i < n; i++ {
		f := map[string]any{"interface": fmt.Sprintf("lan%d", i), "ra-interval": "30-100", "dns": []any{"fd00:db8:5::1"}}
		if i%2 == 0 {
			f["ra-lifetime"] = 0
		}
		rows = append(rows, row{"/ipv6/nd", fmt.Sprintf("nd%04d", i), f})
	}
	return rows
}

// A listing's warnings come from one validation, and each row has its own.
func TestStatusRowsWarningsOfEachRow(t *testing.T) {
	e, _ := world(t, t0, nil, ndRows(8)...)
	sub := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
	rows := e.Rows("/ipv6/nd")
	got := sub.StatusRows(context.Background(), "/ipv6/nd", rows)
	// One validation for the listing, and one for each row asked alone.
	w := &warnings{}
	for _, r := range rows {
		sub.statusIn(r, w)
	}
	if w.runs != 1 {
		t.Errorf("a listing validated the config %d times", w.runs)
	}
	for _, r := range rows {
		a := &warnings{}
		sub.statusIn(r, a)
		if a.runs != 1 {
			t.Errorf("a row alone validated %d times", a.runs)
		}
	}
	if len(got) != len(rows) {
		t.Fatalf("%d answers for %d rows", len(got), len(rows))
	}
	warned, clean := 0, 0
	for i, r := range rows {
		want, err := sub.Status(context.Background(), r)
		if err != nil || got[i].Err != nil {
			t.Fatal(err, got[i].Err)
		}
		if !reflect.DeepEqual(want, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, want)
		}
		// The positive control and the deny: a row with lifetime 0 carries the warning, one
		// without carries none.
		w := got[i].Status["warnings"].([]string)
		has := len(w) == 1 && strings.HasPrefix(w[0], "W-ND-3")
		if i%2 == 0 {
			if !has {
				t.Errorf("row %s: warnings %v", r.ID, w)
			}
			warned++
		} else {
			if len(w) != 0 {
				t.Errorf("row %s: warnings %v", r.ID, w)
			}
			clean++
		}
	}
	if warned == 0 || clean == 0 {
		t.Fatalf("the rows didn't split: %d warned, %d clean", warned, clean)
	}
	var _ recon.ListStatusSource = sub
	var _ = schema.RowKey{}
}

// FW_MEASURE=1: n rows a row at a time and as a listing.
func TestMeasureNDStatusListing(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("a measurement; FW_MEASURE=1")
	}
	for _, n := range []int{100, 500} {
		e, _ := world(t, t0, nil, ndRows(n)...)
		sub := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
		rows := e.Rows("/ipv6/nd")
		ctx := context.Background()
		t1 := time.Now()
		for _, r := range rows {
			sub.Status(ctx, r)
		}
		each := time.Since(t1)
		t1 = time.Now()
		sub.StatusRows(ctx, "/ipv6/nd", rows)
		t.Logf("%d nd rows: a row at a time %v, one listing %v", n, each, time.Since(t1))
	}
}
