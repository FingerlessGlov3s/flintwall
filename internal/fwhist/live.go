package fwhist

import (
	"time"
)

// Live is the History's live tail (A-4805): new records and new packet log lines as they come, merged as Page merges
// them. A line can come before the record of its decision (the record is made a moment after the first packet, and
// a denied record when its retransmits have been counted), so a line is held up to Hold for its record before it is
// sent as a row of its own; a record is kept KeepFor after it comes, so a later line of it (a retransmit) is folded into
// it and not sent. What it holds is bounded: past MaxHeld lines the oldest is sent as it is.
type Live struct {
	held    []Line
	recent  []map[string]any
	maxHeld int
}

// Hold and KeepFor are the live tail's windows; MaxHeld bounds what it holds.
const (
	Hold    = 4 * time.Second
	KeepFor = DeniedAfter + time.Second
	MaxHeld = 2000
)

// NewLive starts a live tail.
func NewLive() *Live { return &Live{maxHeld: MaxHeld} }

// Record takes a new connection log record (a start, a denied attempt or an end) and gives the rows to send now: its
// row with any held lines of it folded in. A denied attempt the log is still counting comes again with its count;
// it is the same row (the same id), sent again.
func (lv *Live) Record(rec map[string]any, open Open, now time.Time) []map[string]any {
	if str(rec["event"]) == "connection-end" {
		return []map[string]any{EndRow(rec)}
	}
	rows := Fold([]map[string]any{rec}, open, now)
	if len(rows) == 0 {
		return nil
	}
	row := rows[0]
	keep := lv.held[:0]
	for _, l := range lv.held {
		if Matches(row, l) {
			fold(row, l)
			continue
		}
		keep = append(keep, l)
	}
	lv.held = keep
	// The same record again (a denied count) replaces the one kept.
	for i, r := range lv.recent {
		if str(r["id"]) == str(row["id"]) {
			if n, ok := r["log-lines"].(int); ok && row["log-lines"] == nil {
				row["logged"], row["log-lines"], row["log-id"], row["log-text"], row["log-prefix"] = r["logged"], n, r["log-id"], r["log-text"], r["log-prefix"]
			}
			lv.recent = append(lv.recent[:i], lv.recent[i+1:]...)
			break
		}
	}
	lv.recent = append(lv.recent, row)
	return []map[string]any{clone(row)}
}

// Line takes a new packet log line: folded into a record kept that it is of (nothing to send), or held for one.
func (lv *Live) Line(l Line, now time.Time) []map[string]any {
	for _, r := range lv.recent {
		if Matches(r, l) {
			was := r["logged"] == true
			fold(r, l)
			if was {
				return nil
			}
			// The row was sent before its line came: sent again, now saying the packet log has it.
			return []map[string]any{clone(r)}
		}
	}
	// A line of a packet with no connection has no record to wait for.
	if l.Packet() && l.Action() != "accept" {
		return []map[string]any{LineRow(l)}
	}
	lv.held = append(lv.held, l)
	var out []map[string]any
	for len(lv.held) > lv.maxHeld {
		out = append(out, LineRow(lv.held[0]))
		lv.held = lv.held[1:]
	}
	return out
}

// Flush gives the held lines whose wait is over as rows of their own, and forgets records past KeepFor.
func (lv *Live) Flush(now time.Time) []map[string]any {
	var out []map[string]any
	keep := lv.held[:0]
	for _, l := range lv.held {
		if now.Sub(l.Time) >= Hold {
			out = append(out, LineRow(l))
			continue
		}
		keep = append(keep, l)
	}
	lv.held = keep
	rk := lv.recent[:0]
	for _, r := range lv.recent {
		if now.Sub(RecTime(r)) < KeepFor {
			rk = append(rk, r)
		}
	}
	lv.recent = rk
	return out
}

func clone(r map[string]any) map[string]any {
	c := make(map[string]any, len(r))
	for k, v := range r {
		c[k] = v
	}
	return c
}

// Held is how many lines are waiting, for the tests.
func (lv *Live) Held() int { return len(lv.held) }
