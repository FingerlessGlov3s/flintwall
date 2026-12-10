package logging

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
)

// logStore is a logd that answers a read as the daemon does: the entries of the filter, the newest Limit of them
// (1,000 for none, 100,000 at most), oldest first. Entries can be added while a reader is between pages.
type logStore struct {
	fake
	all   []logd.Entry
	reads int
}

func (l *logStore) Read(_ context.Context, f logd.Filter) ([]logd.Entry, error) {
	l.reads++
	var out []logd.Entry
	for _, e := range l.all {
		if f.Match(&e) {
			out = append(out, e)
		}
	}
	n := 1000
	if f.Limit > 0 {
		n = min(f.Limit, 100000)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

func (l *logStore) add(id uint64, at time.Time, msg string) {
	l.all = append(l.all, logd.Entry{ID: id, Time: at, Topic: "system", Message: msg})
}

func readLogPages(t *testing.T, s *Subsystem, q map[string]string, pq paging.Query, between func(page int)) (ids []uint64, pages int) {
	t.Helper()
	for page := 0; page < 500; page++ {
		ctx, pr := recon.WithPageRequest(context.Background(), pq, "id")
		if _, err := s.View(ctx, "/log", q); err != nil {
			t.Fatal(err)
		}
		if !pr.Done {
			t.Fatal("the log did not answer the page request")
		}
		for _, r := range pr.Result.Rows {
			n, _ := strconv.ParseUint(r["id"].(string), 10, 64)
			ids = append(ids, n)
		}
		pages++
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

// A-3975: the log is read newest first, a page at a time, backward from the entry the cursor
// stands at, to the oldest entry the box holds (the API never reached past the newest 1,000). Entries that
// arrive while a reader pages are not sent to it and do not move its pages; ids cross a power of ten and many
// entries share one time. Controls: the same store read with the old words (no page request) is the newest
// 1,000 only; and ascending is refused, not answered with the wrong rows.
func TestLogPagesNewestFirstToTheOldestEntry(t *testing.T) {
	st := &logStore{}
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	const n = 5000
	for i := 1; i <= n; i++ {
		id := uint64(9000 + i) // 9001 .. 14000: the ids cross 10,000
		// 40 entries share each time: a page's edge falls inside a run of one time.
		st.add(id, base.Add(time.Duration(i/40)*time.Second), "entry "+fmt.Sprint(id)+" from 2001:db8::1 and 192.0.2.1")
	}
	s := New(Options{Client: st})
	next := uint64(9000 + n)
	readsBefore := st.reads
	ids, pages := readLogPages(t, s, map[string]string{}, paging.Query{Limit: 100, Sort: "time", Desc: true}, func(int) {
		for k := 0; k < 7; k++ { // the log grows while the reader pages
			next++
			st.add(next, base.Add(time.Hour), "newer")
		}
	})
	if len(ids) != n || pages != n/100 {
		t.Fatalf("%d entries in %d pages, want %d in %d", len(ids), pages, n, n/100)
	}
	for i, id := range ids {
		if want := uint64(9000 + n - i); id != want {
			t.Fatalf("entry %d is id %d, want %d (newest first, each once, numbers as numbers)", i, id, want)
		}
	}
	// Each page is one read of logd for a page and a few more, bounded by the cursor's time, not a read of the
	// whole log's newest end that is widened until it reaches the cursor.
	if reads := st.reads - readsBefore; reads != pages {
		t.Errorf("%d pages took %d reads of logd", pages, reads)
	}
	if len(st.all) <= n {
		t.Fatal("nothing was added while paging, so the test shows nothing about it")
	}
	// The control: the old way of asking is the newest 1,000 and no more.
	rows, err := s.View(context.Background(), "/log", map[string]string{})
	if err != nil || len(rows) != 1000 {
		t.Fatalf("control: an unpaged read is %d rows, %v", len(rows), err)
	}
	// A filter narrows the pages, and the read is bounded by the narrower since.
	ids, _ = readLogPages(t, s, map[string]string{"since": base.Add(100 * time.Second).Format(time.RFC3339)}, paging.Query{Limit: 70, Sort: "time", Desc: true}, nil)
	var want int
	for _, e := range st.all {
		if !e.Time.Before(base.Add(100 * time.Second)) {
			want++
		}
	}
	if len(ids) != want {
		t.Errorf("since: %d entries, want %d", len(ids), want)
	}
	// Ascending is refused.
	ctx, _ := recon.WithPageRequest(context.Background(), paging.Query{Limit: 10, Sort: "time"}, "id")
	if _, err := s.View(ctx, "/log", map[string]string{}); err == nil {
		t.Error("ascending order was answered from a store that keeps the newest")
	}
}

// A run of entries at one time longer than the read asks for is walked through by widening the read, not
// stuck at the same page; ids that sort wrongly as text (8 .. 12) come right.
func TestLogPagesThroughALongRunOfOneTime(t *testing.T) {
	st := &logStore{}
	at := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 3000; i++ {
		st.add(uint64(i), at, "burst") // one time for all of them
	}
	s := New(Options{Client: st})
	ids, _ := readLogPages(t, s, map[string]string{}, paging.Query{Limit: 50, Sort: "time", Desc: true}, nil)
	if len(ids) != 3000 {
		t.Fatalf("%d entries, first %d", len(ids), ids[0])
	}
	seen := map[uint64]bool{}
	for i, id := range ids {
		if seen[id] || id != uint64(3000-i) {
			t.Fatalf("entry %d is %d (seen %v)", i, id, seen[id])
		}
		seen[id] = true
	}
}
