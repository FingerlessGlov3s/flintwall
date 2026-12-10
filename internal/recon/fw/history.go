package fw

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"flintwall.org/flintwall/internal/fwhist"
	"flintwall.org/flintwall/internal/recon"
)

// The connection log's side of the Firewall window's History (A-4721, A-4801): the newest records of a time range,
// each start with its end folded in and whether its connection is still open. A read for the History does not parse
// the whole log: a record's time is read from its line without parsing it, only the records of the range are
// parsed, newest first, until a page's worth match, and then only the end records of those (A-4802).

// HistQuery is what the History asks of the connection log.
type HistQuery struct {
	// From and Until bound the records' times, each inclusive; zero is no bound.
	From, Until time.Time
	// Newest is how many start and denied records to answer, the newest of what matches.
	Newest int
	// Keep is the filter, applied to a parsed record before it counts.
	Keep func(*Record) bool
}

type histCand struct {
	t    time.Time
	rec  *Record
	line []byte
}

// HistoryRecords is the newest q.Newest start and denied records whose times are in range and that q.Keep keeps,
// newest first, and the end records of those starts; full says there were more than q.Newest, so older ones were
// left out.
func (c *ConnLog) HistoryRecords(q HistQuery) (recs []Record, full bool) {
	c.mu.Lock()
	var cands []histCand
	var ends [][]byte
	var endRecs []*Record
	in := func(t time.Time) bool {
		return !t.IsZero() && (q.From.IsZero() || !t.Before(q.From)) && (q.Until.IsZero() || !t.After(q.Until))
	}
	for _, r := range c.ring {
		t, err := time.Parse(time.RFC3339Nano, r.Time)
		if err != nil || !in(t) {
			continue
		}
		switch r.Event {
		case "connection-start", "connection-denied":
			cands = append(cands, histCand{t: t, rec: r})
		case "connection-end":
			endRecs = append(endRecs, r)
		}
	}
	add := func(l []byte) {
		t, err := time.Parse(time.RFC3339Nano, lineTime(l))
		if err != nil || !in(t) {
			return
		}
		switch lineEvent(l) {
		case "connection-start", "connection-denied":
			cands = append(cands, histCand{t: t, line: l})
		case "connection-end":
			ends = append(ends, l)
		}
	}
	for _, l := range c.lines {
		add(l)
	}
	// A denied attempt still being counted is in the history from its first packet, as its line says it now.
	held := make([][]byte, 0, len(c.held))
	for _, l := range c.held {
		held = append(held, l)
	}
	c.mu.Unlock()
	// A line the helper has written replaces what it held: the held copy of a sequence already written goes.
	for _, l := range held {
		add(l)
	}
	slices.SortStableFunc(cands, func(a, b histCand) int { return b.t.Compare(a.t) })
	seen := map[uint64]bool{}
	var oldest time.Time
	for _, cd := range cands {
		r := cd.rec
		if r == nil {
			r = &Record{}
			if json.Unmarshal(cd.line, r) != nil {
				continue
			}
		}
		if seen[r.Sequence] {
			continue
		}
		seen[r.Sequence] = true
		if q.Keep != nil && !q.Keep(r) {
			continue
		}
		if len(recs) == q.Newest {
			full = true
			break
		}
		recs = append(recs, *r)
		oldest = cd.t
	}
	// The end records of the starts kept: an end is a copy of its start, with the start's time.
	starts := map[string]bool{}
	for _, r := range recs {
		if r.Event == "connection-start" && r.ConnectionID != "" {
			starts[r.ConnectionID+"|"+r.Time] = true
		}
	}
	if len(starts) > 0 {
		for _, l := range ends {
			t, _ := time.Parse(time.RFC3339Nano, lineTime(l))
			if t.Before(oldest) {
				continue
			}
			r := &Record{}
			if json.Unmarshal(l, r) == nil && starts[r.ConnectionID+"|"+r.Time] {
				recs = append(recs, *r)
			}
		}
		for _, r := range endRecs {
			if starts[r.ConnectionID+"|"+r.Time] {
				recs = append(recs, *r)
			}
		}
	}
	return recs, full
}

// lineEvent reads a record line's event without parsing the line.
func lineEvent(l []byte) string {
	for _, e := range []string{"connection-start", "connection-denied", "connection-end"} {
		if jsonHas(l, `"event":"`+e+`"`) {
			return e
		}
	}
	return ""
}

func jsonHas(l []byte, s string) bool { return bytes.Contains(l, []byte(s)) }

// openFn is whether a connection is still tracked, from the helper's join table: known only for a connection that
// began since the running helper started, as one from before isn't in its table either way.
func (c *ConnLog) openFn() fwhist.Open {
	j := c.Joins()
	if j == nil || c.helper == nil {
		return nil
	}
	c.helper.mu.Lock()
	since := c.helper.runningSince
	c.helper.mu.Unlock()
	return func(id string) (bool, bool) {
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return false, false
		}
		if _, ok := j.rows[uint32(n)]; ok {
			return true, true
		}
		return false, !since.IsZero()
	}
}

// historyView is the connection log's view read for the History (A-4801): ?newest= with ?from= and ?until= as RFC
// 3339 times, and the view's own filters.
func (s *Firewall) historyView(q map[string]string) ([]map[string]any, error) {
	n, err := strconv.Atoi(q["newest"])
	if err != nil || n < 1 || n > 100000 {
		return nil, recon.BadArg("newest", "E-FW-98", "newest must be a whole number from 1 to 100000")
	}
	hq := HistQuery{Newest: n}
	for k, dst := range map[string]*time.Time{"from": &hq.From, "until": &hq.Until} {
		if v := q[k]; v != "" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return nil, recon.BadArg(k, "E-FW-98", "%s must be an RFC 3339 time", k)
			}
			*dst = t
		}
	}
	f := Filter{Src: q["src"], Dst: q["dst"], Rule: q["rule"], From: q["from-zone"], To: q["to-zone"]}
	hq.Keep = func(r *Record) bool {
		return endpointIs(f.Src, r.Src) && endpointIs(f.Dst, r.Dst) && (f.Rule == "" || r.Rule == f.Rule || r.RuleID == f.Rule) &&
			(f.From == "" || r.FromZone == f.From) && (f.To == "" || r.ToZone == f.To)
	}
	// The History asks for one more than it needs, so it knows whether older records exist.
	recs, _ := s.Conns.HistoryRecords(hq)
	var open fwhist.Open
	for _, r := range recs {
		if r.Event == "connection-start" {
			open = s.Conns.openFn()
			break
		}
	}
	return fwhist.Fold(recordMaps(recs), open, s.o.Now()), nil
}
