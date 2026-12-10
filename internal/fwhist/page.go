package fwhist

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/paging"
)

// Margin is how far apart in time a line and the record it is of can be (the larger of the windows above, and some):
// a page reads both sources this far past its own edges, so a line and its record are always read together, and a
// row nearer than this to where a full read stopped waits for the next page, read with its partners (A-4803).
const Margin = 15 * time.Second

// MaxRead is the most of each source one page reads before it gives up widening: a search that matches little of a
// long range stops here and says there is more, never reads without end.
const MaxRead = 20000

// PageSlack is how many more than a page each source is read for at first.
var PageSlack = 64

// Sources are the History's two reads. Records answers the newest n start and denied records (with their ends) in a
// range, Fold's rows, and the filters both sources share; Lines the newest n packet log lines in a range, or nil when
// the asker may not read the log (A-4804).
type Sources struct {
	Records func(ctx context.Context, from, until time.Time, n int, f map[string]string) ([]map[string]any, error)
	Lines   func(ctx context.Context, from, until time.Time, n int, f map[string]string) ([]Line, error)
	Now     func() time.Time
}

// Query is a History read: a time range (zero is open) and the filters. The filters both sources can apply are
// passed to them; the rest (kind, decision, state, port, protocol, interface, nat) are applied to the merged rows.
type Query struct {
	From, Until time.Time
	Filter      map[string]string
}

// sourceFilters are the filters a record and its lines always agree on, so filtering each source before the merge
// leaves the merge's answer the same.
var sourceFilters = []string{"src", "dst", "rule", "from-zone", "to-zone"}

// QueryOf reads the view's query: from and until as RFC 3339 times, and the filters.
func QueryOf(q map[string]string) (Query, error) {
	out := Query{Filter: map[string]string{}}
	for k, dst := range map[string]*time.Time{"from": &out.From, "until": &out.Until} {
		if v := q[k]; v != "" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return out, fmt.Errorf("%s must be an RFC 3339 time", k)
			}
			*dst = t
		}
	}
	for _, k := range append(append([]string{}, sourceFilters...), "kind", "decision", "state", "protocol", "port", "interface", "nat") {
		if v := q[k]; v != "" {
			out.Filter[k] = v
		}
	}
	for _, k := range []string{"src", "dst"} {
		if v := out.Filter[k]; v != "" {
			if _, err := netip.ParsePrefix(v); err != nil {
				if _, err := netip.ParseAddr(v); err != nil {
					return out, fmt.Errorf("%s must be an address or a prefix", k)
				}
			}
		}
	}
	return out, nil
}

// Keep says a merged row passes the filters.
func Keep(row map[string]any, f map[string]string) bool {
	for k, v := range f {
		switch k {
		case "src", "dst":
			a, _ := endpoint(str(row[k]))
			if !inAddr(v, a) {
				return false
			}
		case "rule", "from-zone", "to-zone", "decision", "state":
			if str(row[k]) != v {
				return false
			}
		case "kind":
			ok := false
			for _, w := range strings.Split(v, ",") {
				switch w {
				case "open":
					ok = ok || str(row["state"]) == StateOpen
				case "allowed":
					ok = ok || str(row["kind"]) == KindConnection
				default:
					ok = ok || str(row["kind"]) == w
				}
			}
			if !ok {
				return false
			}
		case "protocol":
			if Proto(str(row["protocol"])) != Proto(v) {
				return false
			}
		case "port":
			_, sp := endpoint(str(row["src"]))
			_, dp := endpoint(str(row["dst"]))
			if sp != v && dp != v {
				return false
			}
		case "interface":
			if str(row["in-interface"]) != v && str(row["out-interface"]) != v {
				return false
			}
		case "nat":
			n := str(row["nat"])
			switch v {
			case "yes":
				if n == "" || n == "none" {
					return false
				}
			case "no", "none":
				if n != "" && n != "none" {
					return false
				}
			default:
				if n != v {
					return false
				}
			}
		}
	}
	return true
}

func inAddr(want, have string) bool {
	h, err := netip.ParseAddr(have)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(want); err == nil {
		return p.Masked().Contains(h)
	}
	a, err := netip.ParseAddr(want)
	return err == nil && a.Unmap() == h.Unmap()
}

// Page is one page of the History, newest first (sort=-time, the key id), its cursor a row's time and id (A-4803).
// Each source is read for the page's range, widened by Margin above it, the newest n of each; the lines are merged
// into the records; a row less than Margin above where a source's read stopped short is left for the next page,
// whose read holds its partners; and when what is left is less than a page while a source has more, the read is
// widened, four times as many each time, up to MaxRead. Memory and work are a few pages' worth, never the whole log.
func Page(ctx context.Context, src Sources, q Query, pq paging.Query) (paging.Result, error) {
	if pq.Limit < 1 {
		pq.Limit = 500
	}
	if pq.Sort == "" {
		pq.Sort, pq.Desc = "time", true
	}
	if pq.Sort != "time" || !pq.Desc {
		return paging.Result{}, &paging.Error{Param: "sort", Msg: "the history is read newest first: use sort=-time, or none"}
	}
	until := q.Until
	if v, _, ok, err := pq.CursorKey(); err != nil {
		return paging.Result{}, err
	} else if ok {
		if t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(v)); err == nil && (until.IsZero() || t.Before(until)) {
			until = t
		}
	}
	readUntil := time.Time{}
	if !until.IsZero() {
		readUntil = until.Add(Margin)
	}
	readFrom := time.Time{}
	if !q.From.IsZero() {
		readFrom = q.From.Add(-Margin)
	}
	sf := map[string]string{}
	for _, k := range sourceFilters {
		if v := q.Filter[k]; v != "" {
			sf[k] = v
		}
	}
	n := pq.Limit + PageSlack
	for {
		recs, err := src.Records(ctx, readFrom, readUntil, n+1, sf)
		if err != nil {
			return paging.Result{}, err
		}
		recFull := countDecisions(recs) > n
		var lines []Line
		lineFull := false
		if src.Lines != nil {
			if lines, err = src.Lines(ctx, readFrom, readUntil, n+1, sf); err != nil {
				return paging.Result{}, err
			}
			lineFull = len(lines) > n
		}
		// Where each full read stopped: a row is final only when everything Margin below it was read.
		var low time.Time
		if recFull {
			low = oldestDecision(recs)
		}
		if lineFull {
			if t := oldestLine(lines); t.After(low) {
				low = t
			}
		}
		rows := Merge(recs, lines)
		top, err := paging.NewTop(pq, "id")
		if err != nil {
			return paging.Result{}, err
		}
		cut := false
		for _, r := range rows {
			t := RecTime(r)
			if !q.From.IsZero() && t.Before(q.From) || !q.Until.IsZero() && t.After(q.Until) {
				continue
			}
			if str(r["kind"]) == KindEnd {
				continue
			}
			if !low.IsZero() && t.Before(low.Add(Margin)) {
				cut = true
				continue
			}
			if Keep(r, q.Filter) {
				top.Add(r)
			}
		}
		res := top.Result()
		if res.More || !cut {
			return res, nil
		}
		// Fewer than a page are final, and a source has more: read further back.
		if n < MaxRead {
			n = min(n*4, MaxRead)
			continue
		}
		// At the most one page reads: what is final is sent, and the next page reads on from below it.
		res.More = true
		if len(res.Rows) > 0 {
			last := res.Rows[len(res.Rows)-1]
			next, _ := pageAfter(pq, last)
			res.Next = next
		} else {
			res.Next, _ = pageAfter(pq, map[string]any{"time": low.Add(Margin).UTC().Format(time.RFC3339Nano), "id": ""})
		}
		return res, nil
	}
}

// pageAfter is a cursor standing at a row, as the paging package writes one.
func pageAfter(pq paging.Query, row map[string]any) (string, error) {
	q := pq
	q.Limit = 1
	q.After = ""
	res, err := paging.Page([]map[string]any{row, {"time": "0001-01-01T00:00:00Z", "id": ""}}, q, "id")
	if err != nil {
		return "", err
	}
	return res.Next, nil
}

func countDecisions(recs []map[string]any) int {
	n := 0
	for _, r := range recs {
		if k := str(r["kind"]); k == KindConnection || k == KindDenied {
			n++
		}
	}
	return n
}

func oldestDecision(recs []map[string]any) time.Time {
	var t time.Time
	for _, r := range recs {
		if k := str(r["kind"]); k != KindConnection && k != KindDenied {
			continue
		}
		if rt := RecTime(r); t.IsZero() || rt.Before(t) {
			t = rt
		}
	}
	return t
}

func oldestLine(lines []Line) time.Time {
	var t time.Time
	for _, l := range lines {
		if t.IsZero() || l.Time.Before(t) {
			t = l.Time
		}
	}
	return t
}
