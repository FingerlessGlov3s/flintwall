package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/routing"
)

func viewNames() (map[uint32]string, map[uint32]bool) {
	return map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default", 100: "backup"}, map[uint32]bool{}
}

func viewActual(rs ...KernelRoute) *RoutesActual {
	a := &RoutesActual{Routes: map[string]KernelRoute{}, Owned: map[string]bool{}}
	for _, r := range rs {
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		if r.Type == "" {
			r.Type = "unicast"
		}
		a.Routes[r.Key] = r
	}
	return a
}

func defRoute(f family6, table uint32, metric uint32, gw, dev string) KernelRoute {
	return KernelRoute{Table: table, Dst: f.def(), Metric: metric, Proto: protoStatic,
		Hops: []KernelHop{{Gw: netip.MustParseAddr(gw), Dev: dev, Weight: 1}}}
}

type family6 bool

func (f family6) def() netip.Prefix {
	if f {
		return netip.MustParsePrefix("::/0")
	}
	return netip.MustParsePrefix("0.0.0.0/0")
}

// The route views (/ip/route, /ipv6/route) say which interface a route goes out by: a trigger's route
// condition reads immediate-interface from it, and the field was in the status of a configured row
// only, so the condition read nothing, via-interface=X was never true, and the negated form always
// was. Both families; the control is the second route, which the view must not give as the active one.
func TestRouteViewHasTheInterface(t *testing.T) {
	names, managed := viewNames()
	for _, v6 := range []family6{false, true} {
		gw1, gw2 := "192.0.2.1", "198.51.100.1"
		if v6 {
			gw1, gw2 = "2001:db8:1::1", "2001:db8:2::1"
		}
		a := viewActual(defRoute(v6, tableMain, 1000, gw1, "wan0"), defRoute(v6, tableMain, 2000, gw2, "wan1"))
		rows, err := routeViewRows(a, names, managed, routeViewQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 {
			t.Fatalf("v6=%v: %d rows, want 2", bool(v6), len(rows))
		}
		for _, r := range rows {
			want, wantActive, wantGW := "wan1", false, gw2
			if r["metric"] == uint32(1000) {
				want, wantActive, wantGW = "wan0", true, gw1
			}
			if r["immediate-interface"] != want || r["immediate-gw"] != wantGW || r["active"] != wantActive {
				t.Errorf("v6=%v metric %v: interface %v gateway %v active %v, want %s %s %v", bool(v6), r["metric"], r["immediate-interface"], r["immediate-gw"], r["active"], want, wantGW, wantActive)
			}
		}
	}
	// A route with no hop (blackhole) has an empty interface, not a missing field.
	a := viewActual(KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix("198.51.100.0/24"), Metric: 5, Type: "blackhole", Proto: protoStatic})
	rows, _ := routeViewRows(a, names, managed, routeViewQuery{})
	if v, ok := rows[0]["immediate-interface"]; !ok || v != "" {
		t.Errorf("a blackhole's interface: %v, %v", v, ok)
	}
}

// The view answers for one destination in one table, and the filter is the same rows the
// whole view has for it. Control: other tables, other destinations and the other family stay out,
// and a table no one has gives nothing.
func TestRouteViewNarrowsByDestinationAndTable(t *testing.T) {
	names, managed := viewNames()
	a := viewActual(
		defRoute(false, tableMain, 1000, "192.0.2.1", "wan0"), defRoute(false, 100, 1000, "198.51.100.1", "wan1"),
		defRoute(true, tableMain, 1000, "2001:db8:1::1", "wan0"), defRoute(true, 100, 1000, "2001:db8:2::1", "wan1"),
		KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix("203.0.113.0/24"), Metric: 5, Proto: protoStatic, Hops: []KernelHop{{Dev: "lan0", Weight: 1}}})
	q, err := parseRouteViewQuery(map[string]string{"dst-address": "::/0", "table": "backup"}, names, 0)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := routeViewRows(a, names, managed, q)
	if len(rows) != 1 || rows[0]["immediate-interface"] != "wan1" || rows[0]["dst-address"] != "::/0" || rows[0]["table"] != "backup" {
		t.Errorf("::/0 in backup: %v", rows)
	}
	q, _ = parseRouteViewQuery(map[string]string{"dst-address": "0.0.0.0/0"}, names, 0)
	if rows, _ = routeViewRows(a, names, managed, q); len(rows) != 2 {
		t.Errorf("0.0.0.0/0 in any table: %d rows, want 2", len(rows))
	}
	q, _ = parseRouteViewQuery(map[string]string{"dst-address": "0.0.0.0/0", "table": "nosuch"}, names, 0)
	if rows, _ = routeViewRows(a, names, managed, q); len(rows) != 0 {
		t.Errorf("a table no one has: %v", rows)
	}
	q, _ = parseRouteViewQuery(map[string]string{"dst-address": "0.0.0.0/0", "table": "100"}, names, 0)
	if rows, _ = routeViewRows(a, names, managed, q); len(rows) != 1 || rows[0]["immediate-interface"] != "wan1" {
		t.Errorf("a table by number: %v", rows)
	}
	if _, err = parseRouteViewQuery(map[string]string{"dst-address": "not-a-prefix"}, names, 0); err == nil {
		t.Error("a destination that is not a prefix was accepted")
	}
}

// The raw filter the narrow read dumps with agrees with the row filter, on each family, with the
// default route (which has no destination attribute) and a table past 255 (which is an attribute,
// not the header byte).
func TestRouteViewKeepsByRawMessage(t *testing.T) {
	names, _ := viewNames()
	names[1000] = "big"
	cases := []struct {
		name string
		m    synth
		q    map[string]string
		want bool
	}{
		{"v4 default", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("0.0.0.0/0"), metric: 1, gw: netip.MustParseAddr("192.0.2.1")}, map[string]string{"dst-address": "0.0.0.0/0", "table": "main"}, true},
		{"v6 default", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("::/0"), metric: 1, gw: netip.MustParseAddr("2001:db8::1")}, map[string]string{"dst-address": "::/0", "table": "main"}, true},
		{"v4 default asked as v6", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("0.0.0.0/0"), metric: 1}, map[string]string{"dst-address": "::/0", "table": "main"}, false},
		{"v6 default asked as v4", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("::/0"), metric: 1}, map[string]string{"dst-address": "0.0.0.0/0", "table": "main"}, false},
		{"other table", synth{table: 100, proto: 4, dst: netip.MustParsePrefix("0.0.0.0/0"), metric: 1}, map[string]string{"dst-address": "0.0.0.0/0", "table": "main"}, false},
		{"table past 255", synth{table: 1000, proto: 4, dst: netip.MustParsePrefix("2001:db8:5::/48"), metric: 1}, map[string]string{"dst-address": "2001:db8:5::/48", "table": "big"}, true},
		{"same length, other prefix", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("2001:db8:6::/48"), metric: 1}, map[string]string{"dst-address": "2001:db8:5::/48", "table": "main"}, false},
		{"v4 prefix", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("203.0.113.0/24"), metric: 1}, map[string]string{"dst-address": "203.0.113.0/24", "table": "main"}, true},
		{"v4 other length", synth{table: 254, proto: 4, dst: netip.MustParsePrefix("203.0.113.0/25"), metric: 1}, map[string]string{"dst-address": "203.0.113.0/24", "table": "main"}, false},
	}
	for _, c := range cases {
		q, err := parseRouteViewQuery(c.q, names, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := q.keep()(c.m.bytes()); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.want)
		}
	}
}

// The unfiltered view refuses past its bound and says how to narrow; a narrow one never does. The
// control is the same table one route under the bound.
func TestRouteViewBound(t *testing.T) {
	names, managed := viewNames()
	a := viewActual()
	for i := 0; i < routeViewMax; i++ {
		r := KernelRoute{Table: tableMain, Dst: benchPrefix(i), Metric: 1, Type: "unicast", Proto: protoStatic}
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		a.Routes[r.Key] = r
	}
	if rows, err := routeViewRows(a, names, managed, routeViewQuery{}); err != nil || len(rows) != routeViewMax {
		t.Fatalf("at the bound: %d rows, %v", len(rows), err)
	}
	r := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix("203.0.113.9/32"), Metric: 1, Type: "unicast", Proto: protoStatic}
	r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
	a.Routes[r.Key] = r
	if _, err := routeViewRows(a, names, managed, routeViewQuery{}); !errors.Is(err, recon.ErrViewTooBig) {
		t.Errorf("past the bound: %v", err)
	}
	q, _ := parseRouteViewQuery(map[string]string{"dst-address": "203.0.113.9/32", "table": "main"}, names, 0)
	if rows, err := routeViewRows(a, names, managed, q); err != nil || len(rows) != 1 {
		t.Errorf("narrow past the bound: %d rows, %v", len(rows), err)
	}
	// A table of its own with a few routes is listed whatever main holds. The control is main itself, which
	// is over the bound and refused.
	r2 := KernelRoute{Table: 100, Dst: netip.MustParsePrefix("198.51.100.0/24"), Metric: 1, Type: "unicast", Proto: protoStatic}
	r2.Key = routeKeyFull(r2.Table, r2.Dst, r2.Metric, r2.Tos, r2.Src)
	a.Routes[r2.Key] = r2
	names[100] = "alt"
	byTable, _ := parseRouteViewQuery(map[string]string{"table": "alt"}, names, 0)
	if rows, err := routeViewRows(a, names, managed, byTable); err != nil || len(rows) != 1 {
		t.Errorf("a small table beside a big one: %d rows, %v", len(rows), err)
	}
	mainQ, _ := parseRouteViewQuery(map[string]string{"table": "main"}, names, 0)
	if _, err := routeViewRows(a, names, managed, mainQ); !errors.Is(err, recon.ErrViewTooBig) {
		t.Errorf("the big table named: %v", err)
	}
}

// oldLowest is the walk the view used for every row, kept to measure the index against.
func oldLowest(a *RoutesActual, got *KernelRoute) bool {
	for k := range a.Routes {
		o := a.Routes[k]
		if o.Table == got.Table && o.Dst == got.Dst && o.Metric < got.Metric {
			return false
		}
	}
	return true
}

func bigActual(n int) *RoutesActual {
	a := viewActual()
	for i := 0; i < n; i++ {
		r := KernelRoute{Table: tableMain, Dst: benchPrefix(i), Metric: 20, Type: "unicast", Proto: protoStatic,
			Hops: []KernelHop{{Gw: netip.MustParseAddr("192.0.2.1"), Dev: "wan0", Weight: 1}}}
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		a.Routes[r.Key] = r
	}
	return a
}

// TestRouteViewCost measures the view at 2,000 and 10,000 routes, the walk it used to make for each
// row against the index. It logs the times; the check is only that the index is not slower
// than the walk at 10,000 routes, which it is by orders of magnitude.
func TestRouteViewCost(t *testing.T) {
	names, managed := viewNames()
	var oldT, newT time.Duration
	for _, n := range []int{2000, 10000} {
		a := bigActual(n)
		start := time.Now()
		for k := range a.Routes {
			r := a.Routes[k]
			_ = oldLowest(a, &r)
			_ = oldLowest(a, &r)
		}
		oldT = time.Since(start)
		start = time.Now()
		if _, err := routeViewRows(a, names, managed, routeViewQuery{}); err != nil {
			t.Fatal(err)
		}
		newT = time.Since(start)
		t.Logf("%d routes: the walk (two per row) %s, the view now %s", n, oldT.Round(time.Millisecond), newT.Round(time.Millisecond))
	}
	if newT > oldT {
		t.Errorf("the indexed view (%s) is slower than the walk (%s) at 10,000 routes", newT, oldT)
	}
}

// benchPrefix is the i-th of a great many distinct prefixes, in the documentation range.
func benchPrefix(i int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}), 64).Masked()
}

// ROUTE-VIA-1. A route with several next hops lists the interface of every hop, in the kernel's
// order and each once, as hop-interfaces; a single-hop route lists its one, a route with no hop none.
// Both families (IPv6 multipath is separate kernel code and its hops come from RTA_MULTIPATH too).
// immediate-interface stays the first hop's. Controls: the single-hop row beside the ECMP one, and a
// third hop the kernel marks dead (wan9), which is not listed.
func TestRouteViewListsEveryHopsInterface(t *testing.T) {
	names, managed := viewNames()
	for _, v6 := range []family6{false, true} {
		gw := func(a, b string) (netip.Addr, netip.Addr) {
			if v6 {
				return netip.MustParseAddr("2001:db8:" + a + "::1"), netip.MustParseAddr("2001:db8:" + b + "::1")
			}
			return netip.MustParseAddr("192.0.2." + a), netip.MustParseAddr("198.51.100." + b)
		}
		g1, g2 := gw("1", "2")
		ecmp := KernelRoute{Table: tableMain, Dst: v6.def(), Metric: 1000, Proto: protoStatic,
			Hops: []KernelHop{{Gw: g1, Dev: "wan0", Weight: 1}, {Gw: g2, Dev: "wan1", Weight: 1}, {Gw: g2, Dev: "wan9", Weight: 1, Flags: flagDead | flagLinkdown}}}
		same := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix(map[bool]string{false: "203.0.113.0/24", true: "2001:db8:3::/48"}[bool(v6)]), Metric: 5, Proto: protoStatic,
			Hops: []KernelHop{{Gw: g1, Dev: "lan0", Weight: 1}, {Gw: g2, Dev: "lan0", Weight: 1}}}
		single := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix(map[bool]string{false: "198.51.100.0/24", true: "2001:db8:4::/48"}[bool(v6)]), Metric: 5, Proto: protoStatic,
			Hops: []KernelHop{{Gw: g1, Dev: "wan0", Weight: 1}}}
		black := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix(map[bool]string{false: "192.0.2.128/25", true: "2001:db8:5::/48"}[bool(v6)]), Metric: 5, Type: "blackhole", Proto: protoStatic}
		rows, err := routeViewRows(viewActual(ecmp, same, single, black), names, managed, routeViewQuery{})
		if err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{ecmp.Dst.String(): {"wan0", "wan1"}, same.Dst.String(): {"lan0"}, single.Dst.String(): {"wan0"}, black.Dst.String(): {}}
		for _, r := range rows {
			dst := r["dst-address"].(string)
			got, ok := r["hop-interfaces"].([]string)
			if !ok || len(got) != len(want[dst]) {
				t.Errorf("v6=%v %s: hop-interfaces %v (%T), want %v", bool(v6), dst, r["hop-interfaces"], r["hop-interfaces"], want[dst])
				continue
			}
			for i := range got {
				if got[i] != want[dst][i] {
					t.Errorf("v6=%v %s: hop-interfaces %v, want %v", bool(v6), dst, got, want[dst])
				}
			}
			if dst == ecmp.Dst.String() && r["immediate-interface"] != "wan0" {
				t.Errorf("v6=%v: immediate-interface %v, want the first hop's wan0", bool(v6), r["immediate-interface"])
			}
		}
	}
}

// A lookup is answered without reading the route table. A Routes with nothing behind it would fail
// (a nil dereference) on the read, and answers the lookup; the control is a route action that does need the read.
func TestLookupActionDoesNotReadTheTable(t *testing.T) {
	s := &Routes{}
	out, err := s.Action(context.Background(), routing.Route4.Path, "lookup", nil, "", map[string]any{"destination": "127.0.0.1"})
	if err != nil || out == nil {
		t.Fatalf("lookup: %v %v", out, err)
	}
	defer func() {
		if recover() == nil {
			t.Error("control: a show-routes action with nothing behind the read did not need it")
		}
	}()
	s.Action(context.Background(), routing.Route4.Path, "show-routes", nil, "", map[string]any{})
}

// N4. The kernel keeps one fe80::/64 for each interface, at the same table and metric, and the route view
// listed one of them, as the key of a route has no interface. Both are listed, each with its own interface;
// the control is an IPv4 pair that differs by metric, and an IPv4 pair on two interfaces of one key (which the
// kernel refuses, so the dump never holds it) is not made up by the view.
func TestRouteViewListsRoutesThatDifferOnlyByInterface(t *testing.T) {
	names, managed := viewNames()
	ll := netip.MustParsePrefix("fe80::/64")
	var list []KernelRoute
	for _, dev := range []string{"eth0", "vlan12"} {
		r := KernelRoute{Table: tableMain, Dst: ll, Metric: 256, Proto: 2, Hops: []KernelHop{{Dev: dev, Weight: 1}}, Type: "unicast"}
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		list = append(list, r)
	}
	for _, m := range []uint32{100, 200} {
		r := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix("192.0.2.0/24"), Metric: m, Proto: protoStatic, Hops: []KernelHop{{Dev: "eth0", Weight: 1}}, Type: "unicast"}
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		list = append(list, r)
	}
	routes, dups := indexRoutesDups(list)
	rows, err := routeViewRows(&RoutesActual{Routes: routes, Dups: dups, Owned: map[string]bool{}}, names, managed, routeViewQuery{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range rows {
		got[r["dst-address"].(string)+" "+r["immediate-interface"].(string)]++
	}
	for _, want := range []string{"fe80::/64 eth0", "fe80::/64 vlan12", "192.0.2.0/24 eth0"} {
		if got[want] == 0 {
			t.Errorf("no row %q in %v", want, got)
		}
	}
	if len(rows) != 4 {
		t.Errorf("%d rows, want 4: %v", len(rows), got)
	}
	// The reconcile's own index still holds one route a key.
	if len(routes) != 3 {
		t.Errorf("index holds %d, want 3", len(routes))
	}
}

// A-5402, lab 8 finding 2. The route view paged from what the core holds (a narrowed or reconcile read, routes and the
// ones beside them under one key) lists every route exactly once at every page size, the twins of both families
// included: the read through the view's own code, page by page through the cursor it hands out.
func TestRouteViewPagedFromARead(t *testing.T) {
	names, managed := viewNames()
	routes, dups := indexRoutesDups(twinRoutes())
	a := &RoutesActual{Routes: routes, Dups: dups, Owned: map[string]bool{}}
	all, err := routeViewRows(a, names, managed, routeViewQuery{})
	if err != nil {
		t.Fatal(err)
	}
	// By what a row shows: the IPv4 TOS twins show the same destination, interface and gateway, so that name is two rows.
	want := map[string]int{}
	for _, r := range all {
		want[fmt.Sprint(r["dst-address"], " ", r["immediate-interface"], " ", r["immediate-gw"])]++
	}
	if len(all) != len(twinRoutes()) {
		t.Fatalf("control, the whole read: %d rows for %d routes", len(all), len(twinRoutes()))
	}
	for _, limit := range []int{1, 2, 3, 5} {
		got := map[string]int{}
		after := ""
		for page := 0; page < 40; page++ {
			pr := &recon.PageRequest{Query: paging.Query{Limit: limit, After: after}}
			if _, err := routeViewRowsPaged(a, names, managed, routeViewQuery{}, pr); err != nil || !pr.Done {
				t.Fatalf("limit %d: %v, done %v", limit, err, pr.Done)
			}
			for _, r := range pr.Result.Rows {
				got[fmt.Sprint(r["dst-address"], " ", r["immediate-interface"], " ", r["immediate-gw"])]++
			}
			if !pr.Result.More {
				break
			}
			after = pr.Result.Next
		}
		for k, c := range want {
			if got[k] != c {
				t.Errorf("limit %d: %s listed %d times, want %d", limit, k, got[k], c)
			}
		}
		for k, c := range got {
			if want[k] == 0 {
				t.Errorf("limit %d: %s listed %d times, which no route is", limit, k, c)
			}
		}
	}
}