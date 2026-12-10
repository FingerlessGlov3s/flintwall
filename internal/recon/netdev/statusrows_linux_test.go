package netdev

import (
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// TestStatusRowsLab is the check behind the listing's status of links, addresses, neighbours,
// tables and rules. It needs root on a box nobody else uses: FW_LAB_STATUS=N makes N
// dummy interfaces with an IPv6 address each (an IPv4 one for the first 200), a permanent
// neighbour of each family, N IPv6 routes and N rules, and removes them. It compares each row's
// status asked alone with the listing's, and times both.
func TestStatusRowsLab(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_LAB_STATUS"), &n)
	if b, err := os.ReadFile("/root/.fw-status-lab"); n == 0 && err == nil { // a lab VM's marker, for the break checks
		fmt.Sscan(string(b), &n)
	}
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a lab check: FW_LAB_STATUS=<rows> as root, or a row count in /root/.fw-status-lab")
	}
	var batch strings.Builder
	cleanup := func() {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "link del fwst%d\n", i)
		}
		c := exec.Command("ip", "-force", "-batch", "-")
		c.Stdin = strings.NewReader(b.String())
		c.Run()
		var r strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&r, "rule del pref %d\n", 20000+i)
		}
		for _, fam := range []string{"-4", "-6"} {
			c = exec.Command("ip", fam, "-force", "-batch", "-")
			c.Stdin = strings.NewReader(r.String())
			c.Run()
		}
	}
	cleanup()
	defer cleanup()
	for i := 0; i < n; i++ {
		fmt.Fprintf(&batch, "link add fwst%d type dummy\nlink set fwst%d up\n", i, i)
	}
	run := func(batch string, fam ...string) {
		t.Helper()
		c := exec.Command("ip", append(fam, "-batch", "-")...)
		c.Stdin = strings.NewReader(batch)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("ip: %v %s", err, out)
		}
	}
	run(batch.String())
	batch.Reset()
	var v4 strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&batch, "addr add 2001:db8:100:%x::1/64 dev fwst%d nodad\n", i, i)
		if i < 200 {
			fmt.Fprintf(&v4, "addr add 192.0.2.%d/32 dev fwst%d\n", 1+i, i)
		}
		fmt.Fprintf(&batch, "neigh add 2001:db8:100:%x::2 lladdr 02:00:00:00:%02x:%02x dev fwst%d nud permanent\n", i, i>>8, i&255, i)
		fmt.Fprintf(&batch, "route add 2001:db8:200:%x::/64 dev fwst%d\n", i, i)
		fmt.Fprintf(&batch, "rule add pref %d from 2001:db8:300:%x::/64 lookup main\n", 20000+i, i)
		fmt.Fprintf(&v4, "rule add pref %d fwmark %d lookup main\n", 20000+i, 1+i)
	}
	run(batch.String(), "-6")
	run(v4.String(), "-4")

	set, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var links *Links
	var routes *Routes
	var rules *Rules
	for _, s := range set.Subsystems {
		switch v := s.(type) {
		case *Links:
			links = v
		case *Routes:
			routes = v
		case *Rules:
			rules = v
		}
	}
	rowsOf := func(path string, fields func(i int) map[string]any) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i := 0; i < n; i++ {
				id := fmt.Sprintf("01J%023d", i)
				r := row(t, o[path], id, fields(i))
				if o[path].Kind == schema.Ordered {
					r = schema.NewRow(id, fmt.Sprintf("a%06d", i))
					for k, v := range fields(i) {
						val, err := o[path].Field(k).Type.Normalize(v)
						if err != nil {
							t.Fatal(err)
						}
						r = r.With(k, val)
					}
				}
				b.Put(path, r)
			}
		})
	}
	cases := []struct {
		name   string
		path   string
		sub    any
		fields func(i int) map[string]any
		exact  bool
	}{
		{"loopback", "/interface/loopback", links, func(i int) map[string]any { return map[string]any{"name": fmt.Sprintf("fwst%d", i)} }, false},
		{"address v6", "/ipv6/address", links, func(i int) map[string]any {
			return map[string]any{"address": fmt.Sprintf("2001:db8:100:%x::1/64", i), "interface": fmt.Sprintf("fwst%d", i)}
		}, true},
		{"neighbour v6", "/ipv6/neighbor", links, func(i int) map[string]any {
			return map[string]any{"address": fmt.Sprintf("2001:db8:100:%x::2", i), "interface": fmt.Sprintf("fwst%d", i), "mac-address": fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&255)}
		}, true},
		{"rule", "/routing/rule", rules, func(i int) map[string]any {
			return map[string]any{"action": "lookup", "table": "main", "src-address": fmt.Sprintf("2001:db8:300:%x::/64", i)}
		}, true},
	}
	ctx := t.Context()
	for _, c := range cases {
		e := rowsOf(c.path, c.fields)
		rows := e.Rows(c.path)
		if len(rows) != n {
			t.Fatalf("%s: %d rows", c.name, len(rows))
		}
		var got []recon.RowStatus
		var each []map[string]any
		before := readsNow()
		var t1, t2 time.Duration
		switch s := c.sub.(type) {
		case *Links:
			t0 := time.Now()
			for _, r := range rows {
				m, err := s.Status(ctx, r)
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				each = append(each, m)
			}
			t1 = time.Since(t0)
			mid := readsNow()
			t0 = time.Now()
			got = s.StatusRows(ctx, c.path, rows)
			t2 = time.Since(t0)
			// The listing reads the links once, and the table it needs once; a row at a time reads each for every row.
			d := readsNow().minus(mid)
			if d.links != 1 || d.addrs > 1 || d.neighs > 1 || (c.path == "/ipv6/address" && d.addrs != 1) || (c.path == "/ipv6/neighbor" && d.neighs != 1) {
				t.Errorf("%s: the listing read %+v", c.name, d)
			}
			if r := mid.minus(before); r.links != int64(n) {
				t.Errorf("%s: a row at a time read the links %d times, wanted %d", c.name, r.links, n)
			}
		case *Rules:
			t0 := time.Now()
			for _, r := range rows {
				m, err := s.Status(ctx, r)
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				each = append(each, m)
			}
			t1 = time.Since(t0)
			mid := readsNow()
			t0 = time.Now()
			got = s.StatusRows(ctx, c.path, rows)
			t2 = time.Since(t0)
			if d := readsNow().minus(mid); d.rules != 1 {
				t.Errorf("%s: the listing read the rules %d times", c.name, d.rules)
			}
			if r := mid.minus(before); r.rules != int64(n) {
				t.Errorf("%s: a row at a time read the rules %d times, wanted %d", c.name, r.rules, n)
			}
		}
		for i := range rows {
			if got[i].Err != nil {
				t.Fatalf("%s %d: %v", c.name, i, got[i].Err)
			}
			for _, m := range []map[string]any{each[i], got[i].Status} {
				for _, age := range []string{"used-seconds", "confirmed-seconds", "updated-seconds"} {
					delete(m, age) // seconds since the kernel last touched the entry move between two reads
				}
			}
			if c.path == "/routing/rule" && len(rows) > ruleListRows {
				// A listing of many rows leaves the whole rule list out of each: a row alone has it.
				if l, _ := got[i].Status["kernel-rule-list"].([]string); len(l) != 0 {
					t.Errorf("%s row %d: the listing carries %d rules in the row", c.name, i, len(l))
				}
				delete(each[i], "kernel-rule-list")
				delete(got[i].Status, "kernel-rule-list")
			}
			if c.exact {
				if !reflect.DeepEqual(each[i], got[i].Status) {
					t.Errorf("%s row %d: listing %v, alone %v", c.name, i, got[i].Status, each[i])
				}
			} else if !sameKeys(each[i], got[i].Status) {
				t.Errorf("%s row %d: listing keys %v, alone %v", c.name, i, keysOf(got[i].Status), keysOf(each[i]))
			}
		}
		t.Logf("%s, %d rows: a row at a time %v, one listing %v", c.name, n, t1.Round(time.Millisecond), t2.Round(time.Millisecond))
		// The values are the kernel's, not a default: the first row's address is present, and
		// a row for an address the kernel doesn't hold says so.
		if c.name == "address v6" && (got[0].Status["present"] != true) {
			t.Errorf("the first address isn't present: %v", got[0].Status)
		}
		if c.name == "neighbour v6" && got[0].Status["state"] != "permanent" {
			t.Errorf("the first neighbour: %v", got[0].Status)
		}
	}
	// The control: an address the kernel doesn't hold.
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J00000000000000000000099", map[string]any{"address": "2001:db8:100:ffff::1/64", "interface": "fwst0"}))
	})
	miss := links.StatusRows(ctx, "/ipv6/address", e.Rows("/ipv6/address"))
	if miss[0].Err != nil || miss[0].Status["present"] != false {
		t.Errorf("an address that isn't there: %v %v", miss[0].Status, miss[0].Err)
	}

	// Routes: the kernel's routes are read once; the table rows' counts agree.
	te := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for i := 0; i < 20; i++ {
			b.Put("/routing/table", row(t, o["/routing/table"], fmt.Sprintf("01J%023d", i), map[string]any{"name": fmt.Sprintf("t%d", i)}))
			b.Put("/ip/route", row(t, o["/ip/route"], fmt.Sprintf("01J%023d", 200+i), map[string]any{"dst-address": fmt.Sprintf("192.0.2.%d/32", i), "gateway": []any{fmt.Sprintf("fwst%d", i)}}))
			b.Put("/ipv6/route", row(t, o["/ipv6/route"], fmt.Sprintf("01J%023d", 100+i), map[string]any{"dst-address": fmt.Sprintf("2001:db8:200:%x::/64", i), "gateway": []any{fmt.Sprintf("fwst%d", i)}}))
		}
	})
	// Table t0 is the main table (254), which holds this check's routes, so its count is real.
	routes.k.lastRoutes.Store(&RoutesDesired{Tables: []TableInfo{{ID: 254, Name: "t0"}}})
	for _, path := range []string{"/routing/table", "/ip/route", "/ipv6/route"} {
		rows := te.Rows(path)
		t0 := time.Now()
		var each []map[string]any
		for _, r := range rows {
			m, err := routes.Status(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			each = append(each, m)
		}
		t1 := time.Since(t0)
		mid := readsNow()
		t0 = time.Now()
		got := routes.StatusRows(ctx, path, rows)
		t2 := time.Since(t0)
		if d := readsNow().minus(mid); d.routes != 1 {
			t.Errorf("%s: the listing read the routes %d times", path, d.routes)
		}
		for i := range rows {
			if got[i].Err != nil || !reflect.DeepEqual(each[i], got[i].Status) {
				t.Errorf("%s row %d: listing %v (%v), alone %v", path, i, got[i].Status, got[i].Err, each[i])
			}
		}
		if path == "/routing/table" {
			if c, _ := got[0].Status["route-count-ipv6"].(int); c < n {
				t.Errorf("the main table's IPv6 route count is %v, with %d routes added", got[0].Status["route-count-ipv6"], n)
			}
		}
		t.Logf("%s, %d rows with %d routes in the kernel: a row at a time %v, one listing %v", path, len(rows), n, t1.Round(time.Millisecond), t2.Round(time.Millisecond))
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameKeys(a, b map[string]any) bool { return reflect.DeepEqual(keysOf(a), keysOf(b)) }

type readCounts struct{ links, addrs, neighs, rules, routes int64 }

func readsNow() readCounts {
	return readCounts{statusReads.links.Load(), statusReads.addrs.Load(), statusReads.neighs.Load(), statusReads.rules.Load(), statusReads.routes.Load()}
}

func (a readCounts) minus(b readCounts) readCounts {
	return readCounts{a.links - b.links, a.addrs - b.addrs, a.neighs - b.neighs, a.rules - b.rules, a.routes - b.routes}
}
