package fw

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
)

// readConnPages follows next through the connection view as the API does, with a page request on the context,
// and returns every connection number it was sent, in order, and the number of IPv6 rows.
func readConnPages(t *testing.T, f *Firewall, q map[string]string, pq paging.Query, between func(page int)) (ids []string, v6 int, total int) {
	t.Helper()
	for page := 0; page < 400; page++ {
		ctx, pr := recon.WithPageRequest(context.Background(), pq, "connection-id")
		if _, err := f.View(ctx, "/firewall/connection", q); err != nil {
			t.Fatal(err)
		}
		if !pr.Done {
			t.Fatal("the view did not answer the page request")
		}
		for _, r := range pr.Result.Rows {
			ids = append(ids, fmt.Sprint(r["connection-id"]))
			if strings.Contains(fmt.Sprint(r["src-address"]), ":") {
				v6++
			}
		}
		if pr.Result.Total != nil {
			total = *pr.Result.Total
		}
		if !pr.Result.More {
			return
		}
		pq.After = pr.Result.Next
		if between != nil {
			between(page)
		}
	}
	t.Fatal("never reached the last page")
	return
}

// The API's page request reaches the connection table. A table of 25,000 entries, both families, is
// read through pages of 1,000 (it is refused whole), each connection once and in the table's own number order,
// numbers as numbers (1 .. 25000, not 1, 10, 100). Controls: the same read with no page request is the refusal,
// and a filter narrows what the pages hold.
func TestConnectionViewPagesALargeTable(t *testing.T) {
	const n = 25000
	f := connViewFirewall(t, n)
	ids, v6, total := readConnPages(t, f, map[string]string{}, paging.Query{Limit: 1000}, nil)
	if len(ids) != n || total != n {
		t.Fatalf("%d rows read, total %d, want %d", len(ids), total, n)
	}
	for i, id := range ids {
		if id != strconv.Itoa(i+1) {
			t.Fatalf("row %d is connection %s: numbers are not in numeric order", i, id)
		}
	}
	if v6 != n/2 {
		t.Errorf("%d IPv6 rows of %d", v6, n)
	}
	if _, err := f.View(context.Background(), "/firewall/connection", map[string]string{}); err == nil {
		t.Error("control: the whole table with no page request was answered, so the pages were not what saved it")
	}
	ids, _, total = readConnPages(t, f, map[string]string{"dst-port": "5201"}, paging.Query{Limit: 100}, nil)
	if total != n/50 || len(ids) != n/50 {
		t.Errorf("filtered: %d rows, total %d, want %d", len(ids), total, n/50)
	}
}

// A sort by a counter, newest or greatest first, is paged too; fields cuts a row to its key and the columns
// asked for; a bad cursor is refused.
func TestConnectionViewPagesBySortAndFields(t *testing.T) {
	f := connViewFirewall(t, 3000)
	ids, _, _ := readConnPages(t, f, map[string]string{}, paging.Query{Limit: 700, Sort: "orig-bytes", Desc: true}, nil)
	if len(ids) != 3000 || ids[0] != "3000" || ids[2999] != "1" {
		t.Errorf("%d rows, first %s last %s: want the greatest counter first", len(ids), ids[0], ids[len(ids)-1])
	}
	ctx, pr := recon.WithPageRequest(context.Background(), paging.Query{Limit: 3, Fields: []string{"dst-port"}}, "connection-id")
	if _, err := f.View(ctx, "/firewall/connection", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range pr.Result.Rows {
		if len(r) != 2 || r["dst-port"] == nil || r["connection-id"] == nil {
			t.Errorf("fields: %v", r)
		}
	}
	ctx, _ = recon.WithPageRequest(context.Background(), paging.Query{Limit: 3, After: "garbage"}, "connection-id")
	if _, err := f.View(ctx, "/firewall/connection", map[string]string{}); err == nil {
		t.Error("a cursor that no list gave was accepted")
	}
}

// Connections that come and go and counters that move between two pages: each connection that is in the
// table from the first page to the last is sent exactly once, in either family, whichever way the table moves.
// Control: the test fails if no connection ended while it read.
func TestConnectionViewPagesWhileTheTableChanges(t *testing.T) {
	const n = 3000
	f := connViewFirewall(t, n)
	var gone map[int]bool = map[int]bool{}
	saved := connWalk
	t.Cleanup(func() { connWalk = saved })
	tick := 0
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		return saved(func(c *Conn) bool {
			if gone[int(c.ID)] {
				return true
			}
			c.OrigBytes += uint64(tick) * 7919 * uint64(c.ID%13) // every counter moves
			c.Timeout = uint32(500) - uint32(tick%400)
			return fn(c)
		})
	}
	// Connections 1..3000; while reading, the odd multiples of 7 go (a connection ends) and the table's counters move.
	ids, _, _ := readConnPages(t, f, map[string]string{}, paging.Query{Limit: 250}, func(page int) {
		tick++
		for i := 7; i <= n; i += 14 {
			if i%250 > 0 && i > (page+1)*250 {
				gone[i] = true // ahead of the cursor only
			}
		}
	})
	seen := map[string]int{}
	for _, id := range ids {
		seen[id]++
	}
	for i := 1; i <= n; i++ {
		id := strconv.Itoa(i)
		want := 1
		if gone[i] {
			want = seen[id] // one that ended before its page may or may not have been sent: never twice
		}
		if seen[id] != want || seen[id] > 1 {
			t.Fatalf("connection %d sent %d times", i, seen[id])
		}
		if !gone[i] && seen[id] != 1 {
			t.Fatalf("connection %d was skipped", i)
		}
	}
	if len(gone) == 0 {
		t.Fatal("no connection ended while reading, so the test shows nothing")
	}
}
