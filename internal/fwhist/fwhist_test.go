package fwhist

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/paging"
)

// The expected rows below come from what each synthetic event is (the scenario), not from the code: one allowed
// connection is one row whether or not its rule logged it; one denied attempt is one row whether the connection log,
// the packet log or both saw it; a packet with no connection is a row of kind packet.

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func at(s float64) string {
	return t0.Add(time.Duration(s * float64(time.Second))).Format(time.RFC3339Nano)
}

func rec(seq int, sec float64, event, rule, from, to, proto, src, dst string, extra map[string]any) map[string]any {
	r := map[string]any{"sequence": seq, "time": at(sec), "event": event, "rule": rule, "from-zone": from, "to-zone": to, "protocol": proto, "src": src, "dst": dst, "nat": "none"}
	switch event {
	case "connection-denied":
		r["verdict"], r["count"] = "dropped", 1
	case "connection-start", "connection-end":
		r["verdict"] = "accepted"
		r["connection-id"] = fmt.Sprint(5000 + seq)
	}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func line(id int, sec float64, action, rule, pair, proto, src, spt, dst, dpt string) Line {
	fields := fmt.Sprintf("action=%s rule=%s zone-pair=%s in=eth1 out=eth2 proto=%s src=%s spt=%s dst=%s dpt=%s len=60 ttl=63 ct=new", action, rule, pair, proto, src, spt, dst, dpt)
	if spt == "" {
		fields = fmt.Sprintf("action=%s rule=%s zone-pair=%s in=eth1 out=eth2 proto=%s src=%s dst=%s type=8 code=0 len=84 ttl=64", action, rule, pair, proto, src, dst)
	}
	row := map[string]any{"id": fmt.Sprint(id), "time": at(sec), "topic": "firewall", "severity": "warning", "fields": fields}
	l, ok := LineOf(row)
	if !ok {
		panic(row)
	}
	return l
}

// scenario is one of each case, on both families.
type scenario struct {
	recs  []map[string]any
	lines []Line
	// want is each row's id with what it must say.
	want map[string]string
}

func build(fam string) scenario {
	a, b, c := "192.0.2.10", "198.51.100.20", "203.0.113.50"
	ep := func(x, p string) string { return x + ":" + p }
	if fam == "ipv6" {
		a, b, c = "2001:db8:1::10", "2001:db8:ffff::20", "2001:db8:bad::50"
		ep = func(x, p string) string { return "[" + x + "]:" + p }
	}
	s := scenario{want: map[string]string{}}
	// 1. An allowed connection whose rule does not log: its record only.
	s.recs = append(s.recs, rec(1, 0, "connection-start", "web-out", "LAN", "WAN", "tcp", ep(a, "40001"), ep(b, "443"), nil))
	s.want["c1"] = "connection allowed web-out logged=false"
	// 2. An allowed connection whose rule has log=yes: its record, and the line of its first packet a moment before,
	//    and a retransmit of the SYN a second after. One row.
	s.recs = append(s.recs, rec(2, 10, "connection-start", "ssh-out", "LAN", "WAN", "tcp", ep(a, "40002"), ep(b, "22"), nil))
	s.lines = append(s.lines, line(101, 9.8, "accept", "ssh-out", "LAN->WAN", "tcp", a, "40002", b, "22"), line(102, 11, "accept", "ssh-out", "LAN->WAN", "tcp", a, "40002", b, "22"))
	s.want["c2"] = "connection allowed ssh-out logged=true lines=2"
	// 3. A denied attempt the connection log counted (three SYNs), and the pair's log-default lines of the same
	//    attempt: one row.
	s.recs = append(s.recs, rec(3, 20, "connection-denied", "default-drop", "WAN", "LAN", "tcp", ep(c, "6000"), ep(a, "23"), map[string]any{"count": 3}))
	s.lines = append(s.lines, line(103, 20.1, "drop", "default-drop", "WAN->LAN", "tcp", c, "6000", a, "23"), line(104, 21, "drop", "default-drop", "WAN->LAN", "tcp", c, "6000", a, "23"), line(105, 23, "drop", "default-drop", "WAN->LAN", "tcp", c, "6000", a, "23"))
	s.want["c3"] = "denied denied default-drop logged=true lines=3"
	// 4. A denied attempt only the packet log saw (connection-log-denied off, or a stateless pair's drop).
	s.lines = append(s.lines, line(106, 30, "drop", "deny-telnet", "WAN->DMZ", "tcp", c, "6001", b, "23"))
	s.want["p106"] = "denied denied deny-telnet"
	// 5. A packet with no connection: an invalid packet, and a stateless pair's miss.
	s.lines = append(s.lines, line(107, 40, "drop", "invalid-drop", "WAN->LAN", "tcp", c, "6002", a, "80"))
	s.want["p107"] = "packet denied invalid-drop"
	s.lines = append(s.lines, line(108, 41, "drop", "stateless-miss", "LAN->PUB", "udp", a, "5000", b, "53"))
	s.want["p108"] = "packet denied stateless-miss"
	// 6. A stateless pair's accept with log=yes: no record can exist, so the line is the row.
	s.lines = append(s.lines, line(109, 50, "accept", "pub-dns", "LAN->PUB", "udp", a, "5001", b, "53"))
	s.want["p109"] = "packet allowed pub-dns"
	// 7. An allowed ICMP echo with log=yes, whose line has no ports.
	s.recs = append(s.recs, rec(4, 60, "connection-start", "ping-out", "LAN", "WAN", map[string]string{"ipv4": "icmp", "ipv6": "ipv6-icmp"}[fam], a, b, nil))
	s.lines = append(s.lines, line(110, 59.9, "accept", "ping-out", "LAN->WAN", map[string]string{"ipv4": "icmp", "ipv6": "icmpv6"}[fam], a, "", b, ""))
	s.want["c4"] = "connection allowed ping-out logged=true lines=1"
	// 8. An ended connection (connection-log-send=both): the start row with the end folded in.
	s.recs = append(s.recs, rec(5, 70, "connection-start", "web-out", "LAN", "WAN", "tcp", ep(a, "40003"), ep(b, "443"), map[string]any{"connection-id": "7777"}))
	s.recs = append(s.recs, rec(9, 70, "connection-end", "web-out", "LAN", "WAN", "tcp", ep(a, "40003"), ep(b, "443"), map[string]any{"connection-id": "7777", "ended": at(130), "duration": 60, "orig-bytes": 100, "reply-bytes": 900}))
	s.want["c5"] = "connection allowed web-out logged=false state=ended duration=60"
	// 9. Controls: a line that looks like case 2's but of another rule, and one of the same flow out of the window.
	s.lines = append(s.lines, line(111, 10.2, "accept", "other-rule", "LAN->WAN", "tcp", a, "40002", b, "22"))
	s.want["p111"] = "packet allowed other-rule"
	s.lines = append(s.lines, line(112, 10+AllowedAfter.Seconds()+1, "accept", "ssh-out", "LAN->WAN", "tcp", a, "40002", b, "22"))
	s.want["p112"] = "packet allowed ssh-out"
	return s
}

func says(r map[string]any) string {
	s := fmt.Sprintf("%v %v %v", r["kind"], r["decision"], r["rule"])
	if strings.HasPrefix(fmt.Sprint(r["id"]), "c") {
		s += fmt.Sprintf(" logged=%v", r["logged"] == true)
		if n, ok := r["log-lines"].(int); ok {
			s += fmt.Sprintf(" lines=%d", n)
		}
	}
	if r["state"] == StateEnded {
		s += fmt.Sprintf(" state=ended duration=%v", r["duration"])
	}
	return s
}

func TestMergeOneRowPerDecision(t *testing.T) {
	for _, fam := range []string{"ipv4", "ipv6"} {
		s := build(fam)
		rows := Merge(Fold(s.recs, nil, t0), s.lines)
		got := map[string]string{}
		for _, r := range rows {
			got[fmt.Sprint(r["id"])] = says(r)
		}
		for id, w := range s.want {
			if got[id] != w {
				t.Errorf("%s: row %s says %q, want %q", fam, id, got[id], w)
			}
		}
		for id := range got {
			if _, ok := s.want[id]; !ok {
				t.Errorf("%s: an extra row %s: %s", fam, id, got[id])
			}
		}
		// Newest first, by time.
		for i := 1; i < len(rows); i++ {
			if RecTime(rows[i]).After(RecTime(rows[i-1])) {
				t.Errorf("%s: rows out of order at %d", fam, i)
			}
		}
		// The control for the fold: with no records, every line is a row of its own (12 lines, 12 rows).
		if n := len(Merge(nil, s.lines)); n != len(s.lines) {
			t.Errorf("%s: control: %d rows from %d lines and no records", fam, n, len(s.lines))
		}
	}
}

// A row carries the kernel's text only in its details fields, and a line folded into a record keeps the record's
// own verdict, zones and NAT.
func TestFoldKeepsTheRecordsWord(t *testing.T) {
	s := build("ipv4")
	s.recs[1]["nat"], s.recs[1]["translated-src"] = "source", "203.0.113.1:40002"
	rows := Merge(Fold(s.recs, nil, t0), s.lines)
	for _, r := range rows {
		if r["id"] == "c2" {
			if r["nat"] != "source" || r["translated-src"] != "203.0.113.1:40002" || r["log-prefix"] != "fw:LAN>WAN:ssh-out" || !strings.Contains(fmt.Sprint(r["log-text"]), "rule=ssh-out") {
				t.Errorf("c2: %v", r)
			}
		}
		if r["id"] == "c1" && (r["log-text"] != nil || r["log-prefix"] != nil) {
			t.Errorf("control: c1 has a log text it has no line for: %v", r)
		}
	}
}

func TestOpenAndAge(t *testing.T) {
	s := build("ipv6")
	open := func(id string) (bool, bool) { return id == "5001", true }
	rows := Fold(s.recs, open, t0.Add(3*24*time.Hour))
	for _, r := range rows {
		switch r["id"] {
		case "c1":
			if r["state"] != StateOpen || r["age"] != int64(3*24*3600) {
				t.Errorf("c1 open for three days: %v %v", r["state"], r["age"])
			}
		case "c2":
			if r["state"] != StateEnded {
				t.Errorf("control: c2 not tracked says %v", r["state"])
			}
		}
	}
	// Not known: no state at all, never a guess.
	for _, r := range Fold(s.recs, func(string) (bool, bool) { return false, false }, t0) {
		if r["id"] == "c2" && r["state"] != nil {
			t.Errorf("unknown says %v", r["state"])
		}
	}
}

// fakeSources answers from a scenario as the core's two reads do: the newest n of a range.
func fakeSources(s scenario, reads *int) Sources {
	return Sources{
		Records: func(_ context.Context, from, until time.Time, n int, f map[string]string) ([]map[string]any, error) {
			*reads++
			var dec []map[string]any
			for _, r := range Fold(s.recs, nil, t0) {
				t := RecTime(r)
				if (!from.IsZero() && t.Before(from)) || (!until.IsZero() && t.After(until)) {
					continue
				}
				dec = append(dec, r)
			}
			sort.SliceStable(dec, func(i, j int) bool { return RecTime(dec[i]).After(RecTime(dec[j])) })
			if len(dec) > n {
				dec = dec[:n]
			}
			return dec, nil
		},
		Lines: func(_ context.Context, from, until time.Time, n int, f map[string]string) ([]Line, error) {
			var out []Line
			for _, l := range s.lines {
				if (!from.IsZero() && l.Time.Before(from)) || (!until.IsZero() && l.Time.After(until)) {
					continue
				}
				out = append(out, l)
			}
			sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
			if len(out) > n {
				out = out[:n]
			}
			return out, nil
		},
	}
}

// Paging across both sources: pages of one row, then of two, then all at once, give the same rows in the same
// order, each once, with the cursor standing between the sources' rows.
func TestPageCursorAcrossSources(t *testing.T) {
	for _, fam := range []string{"ipv4", "ipv6"} {
		s := build(fam)
		reads := 0
		src := fakeSources(s, &reads)
		all, err := Page(context.Background(), src, Query{}, paging.Query{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(all.Rows) != len(s.want) || all.More {
			t.Fatalf("%s: one page has %d rows (more %v), want %d", fam, len(all.Rows), all.More, len(s.want))
		}
		for _, size := range []int{1, 2, 3} {
			var ids []string
			pq := paging.Query{Limit: size}
			for i := 0; i < 50; i++ {
				res, err := Page(context.Background(), src, Query{}, pq)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range res.Rows {
					ids = append(ids, fmt.Sprint(r["id"]))
				}
				if !res.More {
					break
				}
				pq.After = res.Next
			}
			var want []string
			for _, r := range all.Rows {
				want = append(want, fmt.Sprint(r["id"]))
			}
			if strings.Join(ids, " ") != strings.Join(want, " ") {
				t.Errorf("%s: pages of %d: %v, want %v", fam, size, ids, want)
			}
		}
	}
}

// A page whose read of one source stops short leaves a row near the edge to the next page, read with its partners:
// a page of one row with sources answering one row at a time still folds case 3's lines into its record.
func TestPageEdgeKeepsPartnersTogether(t *testing.T) {
	PageSlack = 0
	defer func() { PageSlack = 64 }()
	s := build("ipv4")
	reads := 0
	src := fakeSources(s, &reads)
	pq := paging.Query{Limit: 1}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		res, err := Page(context.Background(), src, Query{}, pq)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Rows {
			id := fmt.Sprint(r["id"])
			if seen[id] {
				t.Errorf("%s twice", id)
			}
			seen[id] = true
			if strings.HasPrefix(id, "p10") && (id == "p103" || id == "p104" || id == "p105") {
				t.Errorf("a line of the counted attempt is a row of its own: %s", id)
			}
			// Each record's row has every line of it folded in, whichever page it falls on: case 2's line one second
			// after its record, read only when the page reads past its own upper edge.
			if want, ok := map[string]int{"c2": 2, "c3": 3, "c4": 1}[id]; ok && (r["logged"] != true || r["log-lines"] != want) {
				t.Errorf("%s on its page: logged %v, %v lines, want %d", id, r["logged"], r["log-lines"], want)
			}
		}
		if !res.More {
			break
		}
		pq.After = res.Next
	}
	if len(seen) != len(s.want) {
		t.Errorf("%d rows, want %d", len(seen), len(s.want))
	}
}

func TestPageFilters(t *testing.T) {
	s := build("ipv6")
	reads := 0
	src := fakeSources(s, &reads)
	count := func(f map[string]string) int {
		q := Query{Filter: f}
		res, err := Page(context.Background(), src, q, paging.Query{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Rows)
	}
	for _, c := range []struct {
		f    map[string]string
		want int
	}{
		{map[string]string{"kind": "allowed"}, 4},
		{map[string]string{"kind": "denied"}, 2},
		{map[string]string{"kind": "packet"}, 5},
		{map[string]string{"kind": "denied,packet"}, 7},
		{map[string]string{"decision": "allowed"}, 7},
		{map[string]string{"rule": "ssh-out"}, 2},
		{map[string]string{"dst": "2001:db8:ffff::/48"}, 9},
		{map[string]string{"port": "23"}, 2},
		{map[string]string{"protocol": "icmpv6"}, 1},
		{map[string]string{}, len(s.want)},
	} {
		if n := count(c.f); n != c.want {
			t.Errorf("%v: %d rows, want %d", c.f, n, c.want)
		}
	}
}

func TestParseFieldsQuoted(t *testing.T) {
	f := ParseFields(`action=drop prefix="my prefix \"x\"" src=2001:db8::1 dpt=22`)
	if f["prefix"] != `my prefix "x"` || f["src"] != "2001:db8::1" || f["dpt"] != "22" || f["action"] != "drop" {
		t.Errorf("%v", f)
	}
}

// Live: a log=yes line comes before its record and is folded into it, not sent; a denied line with no record is sent
// after Hold; a line of a packet with no connection is sent at once; a record's later line (a retransmit) is folded
// and the row sent again only the first time.
func TestLiveTail(t *testing.T) {
	for _, fam := range []string{"ipv4", "ipv6"} {
		s := build(fam)
		lv := NewLive()
		now := t0.Add(9 * time.Second)
		var sent []map[string]any
		send := func(rows []map[string]any) { sent = append(sent, rows...) }
		send(lv.Line(s.lines[0], now)) // case 2's first line, before its record
		if len(sent) != 0 || lv.Held() != 1 {
			t.Fatalf("%s: a line sent before its record could come: %v", fam, sent)
		}
		send(lv.Record(s.recs[1], nil, now.Add(time.Second)))
		if len(sent) != 1 || sent[0]["id"] != "c2" || sent[0]["logged"] != true || lv.Held() != 0 {
			t.Fatalf("%s: the record with its line: %v", fam, sent)
		}
		send(lv.Line(s.lines[1], now.Add(2*time.Second))) // its retransmit: folded, nothing sent
		if len(sent) != 1 {
			t.Errorf("%s: a retransmit's line was sent: %v", fam, sent[1:])
		}
		send(lv.Line(s.lines[5], now.Add(30*time.Second))) // case 4: a denied line with no record
		if len(sent) != 1 {
			t.Errorf("%s: a denied line was sent before its wait: %v", fam, sent)
		}
		send(lv.Flush(now.Add(30*time.Second + Hold)))
		if len(sent) != 2 || sent[1]["id"] != "p106" {
			t.Errorf("%s: after the wait: %v", fam, sent)
		}
		send(lv.Line(s.lines[6], now.Add(31*time.Second))) // case 5: invalid, sent at once
		if len(sent) != 3 || sent[2]["kind"] != KindPacket {
			t.Errorf("%s: a packet line: %v", fam, sent)
		}
		// An end record is sent for the page to fold into its start row.
		send(lv.Record(s.recs[5], nil, now))
		if last := sent[len(sent)-1]; last["kind"] != KindEnd || last["connection-id"] != "7777" {
			t.Errorf("%s: an end: %v", fam, last)
		}
	}
}
