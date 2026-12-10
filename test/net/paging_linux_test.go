//go:build linux

package nettest

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// pageAll follows next through a list on the real core and returns every row, in the order they came, and the
// number of pages. between runs after each page but the last: what happens on the box while a reader is part way.
func pageAll(t *testing.T, b *Box, path string, between func(page int)) (rows []obj, pages int) {
	t.Helper()
	after := ""
	for page := 0; page < 500; page++ {
		p := path
		if after != "" {
			p += "&after=" + url.QueryEscape(after)
		}
		doc := b.Get(p)
		for _, r := range doc["rows"].([]any) {
			rows = append(rows, r.(obj))
		}
		pages++
		if doc["more"] != true {
			return
		}
		next, _ := doc["next"].(string)
		if next == "" || next == after {
			t.Fatalf("%s: more with no way on: %v", path, doc)
		}
		after = next
		if between != nil {
			between(page)
		}
	}
	t.Fatalf("%s: never ended", path)
	return
}

// T-PAGE-1, on the real tables (A-4020, A-4021, A-4022): the connection table of the box's own kernel, both
// families, and the log from the real flintwall-logd, read through the real core by `next` while the box changes
// under the reader. The expected rows are the ones this test made, from outside the product: each connection
// it put in the table and left there is read once, a connection that is taken out may or may not be, none twice;
// every log line written before the first page is read once, newest first, and none written after.
// Controls: a read with no limit is a first page of 1,000 that says more, and a refused page request on a view
// with no key... is not a thing the product has, so the control is the log's ascending order, which is refused.
func TestPagingOnTheBox(t *testing.T) {
	requireLab(t)
	b := newFWBox(t, "fw")
	_, devlog := startLogd(t, b)
	h := addHost(t, b, "mgmt0", 2)
	b.Start()
	x := b.Begin()
	h.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{"ssh"}})
	x.Commit()
	eventually(t, 60*time.Second, "the connection view answers", func() bool {
		code, _ := b.do("GET", "/rest/firewall/connection?limit=1", "", nil)
		return code == 200
	})

	// The log: 3,000 lines of one program, through logd's own syslog socket, 40 to a second of the entry's time.
	send := func(msg string) {
		c, err := net.Dial("unixgram", devlog)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "<14>%s pgtest[1]: %s", time.Now().Format(time.Stamp), msg)
	}
	for i := 1; i <= 3000; i++ {
		send(fmt.Sprintf("pg %05d", i))
	}
	eventually(t, 30*time.Second, "logd has every line", func() bool {
		doc := b.Get("/rest/log?program=pgtest&limit=1")
		tot, _ := doc["total"].(float64)
		return tot >= 3000 || doc["more"] == true && len(b.Rows("/rest/log?program=pgtest&limit=3000")) >= 3000
	})
	late := 0
	rows, pages := pageAll(t, b, "/rest/log?program=pgtest&limit=200", func(int) {
		for k := 0; k < 15; k++ {
			late++
			send(fmt.Sprintf("late %d", late))
		}
	})
	seen := map[string]int{}
	var last uint64 = 1<<63 - 1
	for _, r := range rows {
		msg, _ := r["message"].(string)
		var id uint64
		fmt.Sscan(fmt.Sprint(r["id"]), &id)
		if id >= last {
			t.Fatalf("the log is not newest first, each once: id %d after %d", id, last)
		}
		last = id
		if strings.HasPrefix(msg, "late") {
			t.Errorf("a line written after the first page was sent: %q", msg)
		}
		seen[msg]++
	}
	for i := 1; i <= 3000; i++ {
		if n := seen[fmt.Sprintf("pg %05d", i)]; n != 1 {
			t.Fatalf("line %d was sent %d times (%d lines in %d pages)", i, n, len(rows), pages)
		}
	}
	if late == 0 || pages < 15 {
		t.Errorf("the log was read in %d pages with %d lines written meanwhile: the test shows too little", pages, late)
	}
	// Controls: no limit is a first page that says there is more; ascending is refused, not wrong.
	doc := b.Get("/rest/log?program=pgtest")
	if doc["more"] != true || len(doc["rows"].([]any)) != 1000 || doc["next"] == nil {
		t.Errorf("an unpaged read of 3,000+ lines: %d rows, more %v", len(doc["rows"].([]any)), doc["more"])
	}
	if code, _ := b.do("GET", "/rest/log?program=pgtest&limit=5&sort=time", "", nil); code != 400 {
		t.Errorf("sort=time on the log: %d, want 400", code)
	}

	// The connections: 300 of each family put straight in the kernel's table, in the box's namespace, from
	// documentation addresses, each by its own source port; the table holds nothing else of this kind.
	type tup struct{ src, sport string }
	want := map[tup]bool{}
	insert := func(fam string, i int) tup {
		src, dst := "192.0.2.10", "198.51.100.9"
		args := []string{"-I"}
		if fam == "ipv6" {
			src, dst = "2001:db8::10", "2001:db8:1::9" // -I takes the family from the addresses, and refuses -f
		}
		sport := fmt.Sprint(20000 + i)
		args = append(args, "-p", "tcp", "-s", src, "-d", dst, "--sport", sport, "--dport", "443", "--state", "ESTABLISHED", "-u", "ASSURED", "-t", "3000")
		if out, err := b.NS.Try("conntrack", args...); err != nil {
			t.Fatalf("conntrack %v: %v %s", args, err, out)
		}
		return tup{src, sport}
	}
	remove := func(fam string, i int) {
		src, dst := "192.0.2.10", "198.51.100.9"
		args := []string{"-D"}
		if fam == "ipv6" {
			src, dst = "2001:db8::10", "2001:db8:1::9"
			args = append(args, "-f", "ipv6")
		}
		b.NS.Try("conntrack", append(args, "-p", "tcp", "-s", src, "-d", dst, "--sport", fmt.Sprint(20000+i), "--dport", "443")...)
	}
	for i := 0; i < 300; i++ {
		want[insert("ipv4", i)] = true
		want[insert("ipv6", i)] = true
	}
	doc = b.Get("/rest/firewall/connection?limit=1&dst-port=443")
	if tot, _ := doc["total"].(float64); int(tot) != 600 {
		t.Fatalf("the table holds %v of the 600 connections put in: %v", doc["total"], doc)
	}
	gone := map[tup]bool{}
	next := 300
	crows, cpages := pageAll(t, b, "/rest/firewall/connection?limit=50&dst-port=443", func(page int) {
		// A connection ends, one is made, and every counter moves, while the reader is between pages.
		for k := 0; k < 5; k++ {
			i := 299 - (page*5 + k) // from the end of the table: ahead of the reader, which goes by number
			remove("ipv4", i)
			gone[tup{"192.0.2.10", fmt.Sprint(20000 + i)}] = true
			remove("ipv6", i)
			gone[tup{"2001:db8::10", fmt.Sprint(20000 + i)}] = true
		}
		insert("ipv4", next) // a connection made while paging: it may or may not be sent (its id is the kernel's, not in time order), never twice
		next++
	})
	got := map[tup]int{}
	var prev float64 = -1
	v4, v6 := 0, 0
	for _, r := range crows {
		src, _ := r["src-address"].(string)
		sport := fmt.Sprint(r["src-port"])
		got[tup{src, sport}]++
		if strings.Contains(src, ":") {
			v6++
		} else {
			v4++
		}
		id, _ := r["connection-id"].(float64)
		if id <= prev {
			t.Fatalf("the connections are not in the table's own order, each once: %v after %v", id, prev)
		}
		prev = id
	}
	for k, n := range got {
		if n != 1 {
			t.Errorf("connection %v was sent %d times", k, n)
		}
	}
	for k := range want {
		if got[k] == 0 && !gone[k] {
			t.Errorf("connection %v stayed in the table and was never sent (%d rows, %d pages)", k, len(crows), cpages)
		}
	}
	if v4 == 0 || v6 == 0 || cpages < 6 || len(gone) == 0 {
		t.Errorf("%d IPv4 and %d IPv6 rows in %d pages, %d connections ended meanwhile: the test shows too little", v4, v6, cpages, len(gone))
	}

	// The kernel's route table is read through the same pages (?view=kernel on a config collection that has no
	// declared key): the connected routes of the box's own cables, both families, each once.
	var routes []obj
	rpages := 0
	for _, table := range []string{ipfam.Route4, ipfam.Route6} { // each family's kernel view
		rows, n := pageAll(t, b, "/rest"+table+"?view=kernel&limit=2", nil)
		routes = append(routes, rows...)
		rpages += n
	}
	ids, r4, r6 := map[string]bool{}, 0, 0
	for _, r := range routes {
		key := fmt.Sprint(r["dst-address"], r["table"], r["distance"], r["origin"], r["immediate-interface"])
		if ids[key] {
			t.Errorf("route %v was sent twice", key)
		}
		ids[key] = true
		if strings.Contains(fmt.Sprint(r["dst-address"]), ":") {
			r6++
		} else {
			r4++
		}
	}
	if r4 == 0 || r6 == 0 || rpages < 2 {
		t.Errorf("the route table in %d pages: %d IPv4 routes, %d IPv6: %v", rpages, r4, r6, routes)
	}
}
