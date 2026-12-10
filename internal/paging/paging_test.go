package paging

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func rows(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		// Half IPv4 and half IPv6, so the order by address differs from the order of the text.
		var a netip.Addr
		if i%2 == 0 {
			a = netip.AddrFrom4([4]byte{192, 0, byte(i >> 8 % 256), byte(i % 256)})
		} else {
			a = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i >> 4), byte(i)})
		}
		out[i] = map[string]any{"id": fmt.Sprintf("r%06d", i), "addr": a.String(), "n": i % 97}
	}
	return out
}

func readAll(t *testing.T, all []map[string]any, q Query) []map[string]any {
	t.Helper()
	var got []map[string]any
	pages := 0
	for {
		res, err := Page(all, q, "id")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, res.Rows...)
		pages++
		if !res.More {
			break
		}
		if res.Next == "" || len(res.Rows) != q.Limit {
			t.Fatalf("page %d: more with next %q and %d rows", pages, res.Next, len(res.Rows))
		}
		q.After = res.Next
	}
	return got
}

// 25,000 rows in pages of 1,000 come back once each, in a stable order, with more on every page but the
// last; sorted by address, IPv6 sorts as addresses and not as text; descending is the reverse.
func TestPageReadsEveryRowOnce(t *testing.T) {
	all := rows(25000)
	for _, sortBy := range []string{"", "n", "addr"} {
		for _, desc := range []bool{false, true} {
			got := readAll(t, all, Query{Limit: 1000, Sort: sortBy, Desc: desc})
			if len(got) != len(all) {
				t.Fatalf("sort %q desc %v: %d rows", sortBy, desc, len(got))
			}
			seen := map[string]bool{}
			for i, r := range got {
				id := r["id"].(string)
				if seen[id] {
					t.Fatalf("sort %q: %s twice", sortBy, id)
				}
				seen[id] = true
				if i > 0 && before(r, got[i-1], Query{Sort: sortBy, Desc: desc}, "id") {
					t.Fatalf("sort %q desc %v: row %d is out of order", sortBy, desc, i)
				}
			}
		}
	}
	// Addresses: 2001:db8::1 is after 192.0.2.1 as an address (IPv4 sorts before IPv6) though "2" < "1"
	// as text would put it first: the control that the order is not the text's.
	if Compare("192.0.2.255", "2001:db8::1") >= 0 || Compare("2001:db8::9", "2001:db8::10") >= 0 {
		t.Error("addresses are compared as text")
	}
	if Compare("2001:db8::9", "2001:db8::10") >= 0 && "2001:db8::9" < "2001:db8::10" {
		t.Error("control")
	}
}

// A row that goes between two pages skips nothing else: the cursor is compared by value. Control: the same
// cursor with the row still there reads the same next page.
func TestPageSurvivesRemovedRows(t *testing.T) {
	all := rows(300)
	q := Query{Limit: 100}
	p1, _ := Page(all, q, "id")
	q.After = p1.Next
	same, _ := Page(all, q, "id")
	// Remove the row the cursor stands for, and one on the next page.
	last := p1.Rows[len(p1.Rows)-1]["id"]
	var left []map[string]any
	for _, r := range all {
		if r["id"] != last && r["id"] != "r000150" {
			left = append(left, r)
		}
	}
	p2, err := Page(left, q, "id")
	if err != nil {
		t.Fatal(err)
	}
	if same.Rows[0]["id"] != "r000100" || p2.Rows[0]["id"] != "r000100" {
		t.Errorf("the next page starts at %v / %v", same.Rows[0]["id"], p2.Rows[0]["id"])
	}
	if len(p2.Rows) != 100 || p2.Rows[50]["id"] != "r000151" {
		t.Errorf("a removed row shifted the page: %v", p2.Rows[50]["id"])
	}
}

// A cursor made for another sort is refused, naming the parameter; so is one that is not a cursor.
func TestCursorOfAnotherSort(t *testing.T) {
	all := rows(50)
	p, _ := Page(all, Query{Limit: 10, Sort: "n"}, "id")
	for _, q := range []Query{{Limit: 10, After: p.Next}, {Limit: 10, Sort: "n", Desc: true, After: p.Next}, {Limit: 10, After: "garbage"}} {
		_, err := Page(all, q, "id")
		var pe *Error
		if !errors.As(err, &pe) || pe.Param != "after" {
			t.Errorf("%+v: %v", q, err)
		}
	}
	if _, err := Page(all, Query{Limit: 10, Sort: "n", After: p.Next}, "id"); err != nil {
		t.Errorf("control, its own sort: %v", err)
	}
}

// Top keeps a page of a stream in memory of the page's size, and gives what Page gives.
func TestTopMatchesPage(t *testing.T) {
	all := rows(5000)
	for _, q := range []Query{{Limit: 700}, {Limit: 700, Sort: "n", Desc: true}, {Limit: 64, Sort: "addr"}} {
		want := readAll(t, all, q)
		var got []map[string]any
		for {
			top, err := NewTop(q, "id")
			if err != nil {
				t.Fatal(err)
			}
			for i := len(all) - 1; i >= 0; i-- { // fed in another order than sorted
				top.Add(all[i])
			}
			if len(top.h.rows) > q.Limit {
				t.Fatal("the heap grew past the page")
			}
			res := top.Result()
			got = append(got, res.Rows...)
			if !res.More {
				break
			}
			q.After = res.Next
		}
		if len(got) != len(want) {
			t.Fatalf("%+v: %d rows, want %d", q, len(got), len(want))
		}
		for i := range got {
			if got[i]["id"] != want[i]["id"] {
				t.Fatalf("%+v: row %d is %v, want %v", q, i, got[i]["id"], want[i]["id"])
			}
		}
	}
}

func TestParseAndFields(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	q, err := Parse(get(map[string]string{"limit": "50", "sort": "-n", "fields": "addr"}), []string{"n", "addr"})
	if err != nil || q.Limit != 50 || !q.Desc || q.Sort != "n" || len(q.Fields) != 1 {
		t.Errorf("%+v %v", q, err)
	}
	for _, bad := range []map[string]string{{"limit": "0"}, {"limit": "10001"}, {"limit": "x"}, {"sort": "nope"}} {
		if _, err := Parse(get(bad), []string{"n"}); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	res, _ := Page(rows(5), Query{Fields: []string{"n"}}, "id")
	if _, has := res.Rows[0]["addr"]; has || res.Rows[0]["id"] == nil || res.Rows[0]["n"] == nil {
		t.Errorf("fields: %v", res.Rows[0])
	}
}

// A list whose rows have no field that names one is refused, not paged by a made identity: a row whose content
// changes between two pages would be sent twice or never.
func TestPageRefusesRowsWithNoIdentity(t *testing.T) {
	all := []map[string]any{{"state": "up", "n": 1}, {"state": "up", "n": 2}}
	_, err := Page(all, Query{Limit: 1}, "name") // "name" is a field no row has
	var pe *Error
	if !errors.As(err, &pe) {
		t.Fatalf("a list with no key was paged: %v", err)
	}
	// The control: the same rows with a key are paged.
	all[0]["name"], all[1]["name"] = "a", "b"
	if res, err := Page(all, Query{Limit: 1}, "name"); err != nil || len(res.Rows) != 1 || !res.More {
		t.Errorf("rows with a key: %v %+v", err, res)
	}
}

// Rows that share a key are each sent once, whichever side of a page's edge they fall. Control: the
// same read of rows with distinct keys, which the first half of the test cannot tell from the fault.
func TestPageRowsThatShareAKey(t *testing.T) {
	all := []map[string]any{
		{"k": "a", "src": "x"}, {"k": "b", "src": "x"}, {"k": "b", "src": "y"}, {"k": "b", "src": "z"}, {"k": "c", "src": "x"},
	}
	for _, sorted := range []string{"", "src"} {
		for _, limit := range []int{1, 2, 3} {
			q := Query{Limit: limit, Sort: sorted}
			var got []string
			for pages := 0; pages < 20; pages++ {
				res, err := Page(all, q, "k")
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range res.Rows {
					if _, leaked := r["\x00ord"]; leaked {
						t.Fatalf("the place among equals went out: %v", r)
					}
					got = append(got, fmt.Sprint(r["k"], r["src"]))
				}
				if !res.More {
					break
				}
				q.After = res.Next
			}
			if len(got) != len(all) {
				t.Errorf("sort %q limit %d: %d rows read of %d: %v", sorted, limit, len(got), len(all), got)
			}
		}
	}
}

// A numeric key is ordered as a number, a time as a time: ids 8 to 12 do not come as 10, 11, 12, 8, 9,
// as a string id, an unsigned number, a signed one, a big one. Controls: the same values in rows of one width.
func TestPageOrdersNumbersAndTimesAsWhatTheyAre(t *testing.T) {
	read := func(rows []map[string]any, q Query, key string, field string) string {
		var out []string
		for pages := 0; pages < 50; pages++ {
			res, err := Page(rows, q, key)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res.Rows {
				out = append(out, fmt.Sprint(r[field]))
			}
			if !res.More {
				break
			}
			q.After = res.Next
		}
		return strings.Join(out, " ")
	}
	var asText, asUint, asInt []map[string]any
	for _, n := range []int{11, 9, 12, 8, 10} {
		asText = append(asText, map[string]any{"id": strconv.Itoa(n)})
		asUint = append(asUint, map[string]any{"id": "r", "sequence": uint64(n)})
		asInt = append(asInt, map[string]any{"id": strconv.Itoa(n), "n": -n})
	}
	if got := read(asText, Query{Limit: 2}, "id", "id"); got != "8 9 10 11 12" {
		t.Errorf("string ids: %s", got)
	}
	for i := range asUint {
		asUint[i]["id"] = fmt.Sprint(asUint[i]["sequence"])
	}
	if got := read(asUint, Query{Limit: 2}, "id", "sequence"); got != "8 9 10 11 12" {
		t.Errorf("uint ids: %s", got)
	}
	if got := read(asUint, Query{Limit: 2, Sort: "sequence", Desc: true}, "id", "sequence"); got != "12 11 10 9 8" {
		t.Errorf("uint, sort=-sequence: %s", got)
	}
	if got := read(asInt, Query{Limit: 2, Sort: "n"}, "id", "n"); got != "-12 -11 -10 -9 -8" {
		t.Errorf("negative numbers: %s", got)
	}
	big := []map[string]any{{"id": "1", "v": uint64(1<<63 + 2)}, {"id": "2", "v": uint64(1<<63 + 1)}, {"id": "3", "v": uint64(1<<63 + 3)}}
	if got := read(big, Query{Limit: 1, Sort: "v"}, "id", "id"); got != "2 1 3" {
		t.Errorf("numbers past 2^53 are rounded together: %s", got)
	}
	times := []map[string]any{
		{"id": "1", "time": "2026-11-28T10:00:06Z"}, {"id": "2", "time": "2026-11-28T10:00:05.5Z"}, {"id": "3", "time": "2026-11-28T10:00:05Z"},
	}
	if got := read(times, Query{Limit: 1, Sort: "time"}, "id", "id"); got != "3 2 1" {
		t.Errorf("times in text order: %s", got)
	}
	// The control: a list that was always right is still right.
	var same []map[string]any
	for _, n := range []int{4, 2, 3, 1} {
		same = append(same, map[string]any{"id": fmt.Sprintf("r%06d", n)})
	}
	if got := read(same, Query{Limit: 3}, "id", "id"); got != "r000001 r000002 r000003 r000004" {
		t.Errorf("fixed-width ids: %s", got)
	}
	// Text and numbers have one order between kinds, so a mixed list is still paged without a repeat.
	mixed := []map[string]any{{"id": "10"}, {"id": "1a"}, {"id": "9"}, {"id": "2001:db8::1"}, {"id": "192.0.2.1"}, {"id": "x"}}
	if got := read(mixed, Query{Limit: 2}, "id", "id"); strings.Count(got, " ") != 5 {
		t.Errorf("a mixed list lost rows: %s", got)
	}
}

// Rows whose other fields change between two pages (a timeout counting down) are each sent once when the list
// has a key, in every order the list offers: the cursor holds the key and the sort value of the last row only.
// The control sorts by the changing field itself, where a row can move across the cursor, which is the one
// documented limit.
func TestPageRowsThatChangeBetweenPages(t *testing.T) {
	const n = 40
	mk := func(tick int) []map[string]any {
		out := make([]map[string]any, n)
		for i := range out {
			out[i] = map[string]any{"id": strconv.Itoa(1000 + i), "timeout": 500 - tick*3 - i, "bytes": tick * (i + 1) * 100}
		}
		return out
	}
	for _, sorted := range []string{"", "id"} {
		q := Query{Limit: 10, Sort: sorted}
		seen := map[string]int{}
		for tick := 0; tick < 100; tick++ {
			res, err := Page(mk(tick), q, "id")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res.Rows {
				seen[r["id"].(string)]++
			}
			if !res.More {
				break
			}
			q.After = res.Next
		}
		if len(seen) != n {
			t.Errorf("sort %q: %d of %d rows read", sorted, len(seen), n)
		}
		for id, c := range seen {
			if c != 1 {
				t.Errorf("sort %q: row %s read %d times", sorted, id, c)
			}
		}
	}
	// The control: sorted by the counting field, rows do move across the cursor, so the test can fail.
	q := Query{Limit: 10, Sort: "timeout"}
	seen := map[string]int{}
	for tick := 0; tick < 100; tick++ {
		res, _ := Page(mk(tick*5), q, "id")
		for _, r := range res.Rows {
			seen[r["id"].(string)]++
		}
		if !res.More {
			break
		}
		q.After = res.Next
	}
	ok := len(seen) == n
	for _, c := range seen {
		ok = ok && c == 1
	}
	if ok {
		t.Error("a sort by a field that changes was exact: the test cannot show the difference")
	}
}

// A stream that asks WantsIdentity before it builds a row gets the same page as one that offers every row, and
// builds far fewer; under a sort it is told yes to all, so it never builds fewer than it must.
func TestTopWantsIdentity(t *testing.T) {
	all := rows(2000)
	for _, q := range []Query{{Limit: 25}, {Limit: 25, Sort: "-"}, {Limit: 25, Desc: false}} {
		if q.Sort == "-" {
			q.Sort = ""
		}
		for _, after := range []string{"", "mid"} {
			q := q
			if after != "" {
				first, _ := Page(all, Query{Limit: 1000}, "id")
				q.After = first.Next
			}
			plain, _ := NewTop(q, "id")
			asked, _ := NewTop(q, "id")
			built := 0
			for k := range all { // a table in no useful order
				i := k * 7919 % len(all)
				plain.Add(all[i])
				if asked.WantsIdentity(all[i]["id"].(string)) {
					built++
					asked.Add(all[i])
				}
			}
			a, b := plain.Result(), asked.Result()
			if fmt.Sprint(a.Rows) != fmt.Sprint(b.Rows) || a.More != b.More || a.Next != b.Next {
				t.Fatalf("after=%q: the page differs when rows are asked for first", after)
			}
			if built >= len(all)/2 {
				t.Errorf("after=%q: %d of %d rows were built", after, built, len(all))
			}
		}
	}
	// Under a sort every identity is wanted.
	top, _ := NewTop(Query{Limit: 1, Sort: "n"}, "id")
	top.Add(all[0])
	if !top.WantsIdentity("zzz") {
		t.Error("under a sort the page cannot be known from the identity")
	}
}

// A table dumped in the page's own order (every row after the first page is past it) still says there is more
// when it asked before building and so built none of them.
func TestTopWantsIdentityInOrder(t *testing.T) {
	all := rows(500)
	top, _ := NewTop(Query{Limit: 10}, "id")
	built := 0
	for _, r := range all {
		if top.WantsIdentity(r["id"].(string)) {
			built++
			top.Add(r)
		}
	}
	res := top.Result()
	if built != 10 || len(res.Rows) != 10 || !res.More || res.Next == "" {
		t.Errorf("built %d, %d rows, more %v, next %q", built, len(res.Rows), res.More, res.Next)
	}
	// The control: a table that fits the page has no more.
	top, _ = NewTop(Query{Limit: 10}, "id")
	for _, r := range all[:10] {
		if top.WantsIdentity(r["id"].(string)) {
			top.Add(r)
		}
	}
	if top.Result().More {
		t.Error("a table of exactly the page's size says there is more")
	}
}

// A-5402. A stream that knows only the start of an identity before it builds a row (routes that share a key) asks
// WantsIdentityPrefix, builds every row the prefix could be, and gets every row exactly once across the pages, in
// both orders, though a page edge falls between rows of one prefix. The control: the same stream asking WantsIdentity
// of the prefix loses rows at the edge.
func TestTopWantsIdentityPrefix(t *testing.T) {
	var all []map[string]any
	for _, p := range []string{"a|", "b|", "c|"} {
		for _, s := range []string{"eth0", "eth1", "eth2", "vlan12"} {
			all = append(all, map[string]any{"id": p + s, "prefix": p})
		}
	}
	read := func(limit int, desc bool, ask func(*Top, string) bool) map[string]int {
		got := map[string]int{}
		after := ""
		for page := 0; page < 2*len(all); page++ {
			top, err := NewTop(Query{Limit: limit, After: after, Desc: desc}, "id")
			if err != nil {
				t.Fatal(err)
			}
			for k := range all {
				r := all[(k*5+3)%len(all)]
				if ask(top, r["prefix"].(string)) {
					top.Add(r)
				}
			}
			res := top.Result()
			for _, r := range res.Rows {
				got[r["id"].(string)]++
			}
			if !res.More {
				break
			}
			after = res.Next
		}
		return got
	}
	for _, desc := range []bool{false, true} {
		for _, limit := range []int{1, 2, 3, 5} {
			got := read(limit, desc, (*Top).WantsIdentityPrefix)
			for _, r := range all {
				if got[r["id"].(string)] != 1 {
					t.Errorf("desc %v limit %d: %s listed %d times", desc, limit, r["id"], got[r["id"].(string)])
				}
			}
		}
	}
	lost := false
	got := read(3, false, (*Top).WantsIdentity)
	for _, r := range all {
		lost = lost || got[r["id"].(string)] == 0
	}
	if !lost {
		t.Error("control: asking WantsIdentity of the prefix lost no row, so this test can't tell the two apart")
	}
}