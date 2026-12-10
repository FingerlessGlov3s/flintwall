package web_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// checkHistoryStandIn reads the History through the real web process and core, merged from the stand-in's two
// sources (A-4721): each fixed record and line is one row of the decision it is, the DMZ's logged connection is one
// row and not two, the open and ended connections say so, and paging a few rows at a time gives each row once.
// Expected from the stand-in's fixed rows (fwtour_test.go), not from the merge.
func checkHistoryStandIn(t *testing.T, fam string, get func(string) map[string]any) {
	t.Helper()
	rows := func(m map[string]any) []map[string]any {
		var out []map[string]any
		for _, r := range m["rows"].([]any) {
			out = append(out, r.(map[string]any))
		}
		return out
	}
	all := rows(get("/rest/firewall/history?limit=500"))
	byID := map[string]map[string]any{}
	for _, r := range all {
		byID[fmt.Sprint(r["id"])] = r
	}
	want := map[string]string{
		"c9001": "connection allowed ended", "c9002": "denied denied ", "c9003": "connection allowed open", "c9004": "connection allowed open",
		"c9006": "connection allowed ended", "p1001": "denied denied ", "p1003": "denied denied ", "p1004": "denied denied ", "p1005": "denied denied ",
		"p1006": "denied denied ", "p1007": "denied denied ",
	}
	for id, w := range want {
		r := byID[id]
		if r == nil {
			t.Errorf("%s: the history has no row %s", fam, id)
			continue
		}
		if got := fmt.Sprintf("%v %v %v", r["kind"], r["decision"], r["state"]); strings.ReplaceAll(got, "<nil>", "") != w {
			t.Errorf("%s: %s says %q, want %q", fam, id, got, w)
		}
	}
	// The DMZ's connection and its rule's log line are one row: the record's, saying the log has it.
	if byID["p1002"] != nil {
		t.Errorf("%s: the logged connection's line is a row of its own", fam)
	}
	if r := byID["c9006"]; r == nil || r["logged"] != true || !strings.Contains(fmt.Sprint(r["log-text"]), "rule=web-out") || r["log-prefix"] != "fw:DMZ>INTERNET:web-out" {
		t.Errorf("%s: the logged connection's row: %v", fam, r)
	}
	if r := byID["c9001"]; r == nil || fmt.Sprint(r["duration"]) != "1800" {
		t.Errorf("%s: the ended connection's duration: %v", fam, r)
	}
	if byID["c9005"] != nil {
		t.Errorf("%s: an end record is a row of its own", fam)
	}
	// Filters: allowed connections only, and denied on IPv6 only.
	for q, ids := range map[string][]string{"kind=allowed": {"c9001", "c9003", "c9004", "c9006"}, "kind=open": {"c9003", "c9004"}, "kind=denied&src=2001:db8:5::/48": {"p1003"}} {
		got := map[string]bool{}
		for _, r := range rows(get("/rest/firewall/history?limit=500&" + q)) {
			got[fmt.Sprint(r["id"])] = true
		}
		for _, id := range ids {
			if !got[id] {
				t.Errorf("%s: %s lacks %s: %v", fam, q, id, got)
			}
		}
		if len(got) != len(ids) {
			t.Errorf("%s: %s gives %v, want %v", fam, q, got, ids)
		}
	}
	// A range: 50 to 30 minutes ago holds the 45- and 40-minute rows and not the 25-minute one.
	now := time.Now().UTC()
	rq := "/rest/firewall/history?limit=500&from=" + url.QueryEscape(now.Add(-50*time.Minute).Format(time.RFC3339Nano)) + "&until=" + url.QueryEscape(now.Add(-30*time.Minute).Format(time.RFC3339Nano))
	in := map[string]bool{}
	for _, r := range rows(get(rq)) {
		in[fmt.Sprint(r["id"])] = true
	}
	if !in["c9006"] || !in["p1001"] || in["c9003"] || in["p1006"] {
		t.Errorf("%s: 50 to 30 minutes ago gives %v", fam, in)
	}
	// Pages of three: each row once, and every fixed row.
	seen := map[string]int{}
	next := ""
	for i := 0; i < 40; i++ {
		p := "/rest/firewall/history?limit=3"
		if next != "" {
			p += "&after=" + url.QueryEscape(next)
		}
		m := get(p)
		for _, r := range rows(m) {
			seen[fmt.Sprint(r["id"])]++
		}
		if m["more"] != true {
			break
		}
		next = fmt.Sprint(m["next"])
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("%s: paging gave %s %d times", fam, id, n)
		}
	}
	for id := range want {
		if seen[id] != 1 {
			t.Errorf("%s: paging never gave %s", fam, id)
		}
	}
}
