package fw

import (
	"errors"
	"flintwall.org/flintwall/internal/recon"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// The connection log's read for the History: the newest of a range, newest first, each start's end with it, held
// denied attempts in, and the records of the range only parsed. Expected from the records written, both families.
func TestHistoryRecords(t *testing.T) {
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	ts := func(s int) string { return t0.Add(time.Duration(s) * time.Second).Format(time.RFC3339Nano) }
	c := &ConnLog{}
	line := func(r Record) []byte { b, _ := json.Marshal(r); return b }
	// Older records loaded from disk, then the helper's lines: starts on both families, a denied attempt, an end.
	c.ring = []*Record{
		{Sequence: 1, Time: ts(0), Event: "connection-start", Src: "192.0.2.10:1000", Dst: "198.51.100.1:443", ConnectionID: "11", Rule: "web"},
		{Sequence: 2, Time: ts(10), Event: "connection-start", Src: "[2001:db8::10]:1000", Dst: "[2001:db8:ff::1]:443", ConnectionID: "12", Rule: "web"},
	}
	c.lines = [][]byte{
		line(Record{Sequence: 3, Time: ts(20), Event: "connection-denied", Src: "203.0.113.5:6000", Dst: "192.0.2.10:23", Rule: "default-drop", Count: 2}),
		line(Record{Sequence: 4, Time: ts(30), Event: "connection-start", Src: "[2001:db8::11]:2000", Dst: "[2001:db8:ff::2]:22", ConnectionID: "14", Rule: "ssh"}),
		// The end of sequence 2 (its start's time, written later).
		line(Record{Sequence: 5, Time: ts(10), Event: "connection-end", Src: "[2001:db8::10]:1000", Dst: "[2001:db8:ff::1]:443", ConnectionID: "12", Rule: "web", Duration: 50, Ended: ts(60)}),
	}
	// A denied attempt still being counted.
	c.held = map[uint64][]byte{6: line(Record{Sequence: 6, Time: ts(40), Event: "connection-denied", Src: "[2001:db8:bad::1]:7000", Dst: "[2001:db8::10]:22", Rule: "default-drop", Count: 1})}
	seqs := func(rs []Record) string {
		s := ""
		for _, r := range rs {
			s += fmt.Sprint(r.Sequence, r.Event[11:12], " ")
		}
		return s
	}
	recs, full := c.HistoryRecords(HistQuery{Newest: 10})
	if got := seqs(recs); got != "6d 4s 3d 2s 1s 5e " || full {
		t.Errorf("all: %q full %v", got, full)
	}
	recs, full = c.HistoryRecords(HistQuery{Newest: 2})
	if got := seqs(recs); got != "6d 4s " || !full {
		t.Errorf("newest 2: %q full %v", got, full)
	}
	// The range from 5 s to 35 s: 4, 3 and 2, with 2's end.
	recs, _ = c.HistoryRecords(HistQuery{Newest: 10, From: t0.Add(5 * time.Second), Until: t0.Add(35 * time.Second)})
	if got := seqs(recs); got != "4s 3d 2s 5e " {
		t.Errorf("a range: %q", got)
	}
	// A filter is applied before a record counts: IPv6 sources only.
	recs, _ = c.HistoryRecords(HistQuery{Newest: 2, Keep: func(r *Record) bool { return r.Src[0] == '[' }})
	if got := seqs(recs); got != "6d 4s " {
		t.Errorf("IPv6 newest 2: %q", got)
	}
	recs, _ = c.HistoryRecords(HistQuery{Newest: 10, Keep: func(r *Record) bool { return r.Src[0] != '[' }})
	if got := seqs(recs); got != "3d 1s " {
		t.Errorf("IPv4: %q", got)
	}
	// The held copy of an attempt already written is not a second record.
	c.lines = append(c.lines, line(Record{Sequence: 6, Time: ts(40), Event: "connection-denied", Src: "[2001:db8:bad::1]:7000", Dst: "[2001:db8::10]:22", Rule: "default-drop", Count: 3}))
	recs, _ = c.HistoryRecords(HistQuery{Newest: 10})
	n := 0
	for _, r := range recs {
		if r.Sequence == 6 {
			n++
			if r.Count != 3 {
				t.Errorf("the written line's count: %d", r.Count)
			}
		}
	}
	if n != 1 {
		t.Errorf("sequence 6 %d times", n)
	}
}

// E-FW-98: the History's arguments are checked before anything is read: newest and the times. Each refusal has its
// valid control (which fails later, on the missing log, and not with the code).
func TestHistoryViewRefusesBadArguments(t *testing.T) {
	var code func(error) string = func(err error) string {
		var ae *recon.ArgError
		if errors.As(err, &ae) {
			return ae.Code
		}
		return ""
	}
	s := &Firewall{}
	for _, q := range []map[string]string{
		{}, {"newest": "0"}, {"newest": "100001"}, {"newest": "x"},
		{"newest": "5", "from": "yesterday"}, {"newest": "5", "until": "2026-13-45"},
	} {
		if _, err := s.historyView(q); code(err) != "E-FW-98" {
			t.Errorf("%v: %v", q, err)
		}
	}
	for _, q := range []map[string]string{{"newest": "1"}, {"newest": "100000", "from": "2026-12-02T10:00:00Z", "until": "2026-12-02T11:00:00+01:00"}} {
		func() {
			defer func() { _ = recover() }() // past the checks, a Firewall with no log has nothing to read
			if _, err := s.historyView(q); code(err) == "E-FW-98" {
				t.Errorf("%v refused: %v", q, err)
			}
		}()
	}
}
