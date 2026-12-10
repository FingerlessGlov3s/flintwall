package netdev

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/paging"
)

// twinRoutes is a route table with routes the kernel keeps under one table, destination and metric: fe80::/64 on four
// interfaces and an IPv6 destination by two source prefixes, and an IPv4 destination at two TOS values. Beside them,
// routes with keys of their own, so a page holds both kinds. Each route's name is what a row says of it: destination,
// interface, TOS and source, which together tell every route here apart.
func twinRoutes() []KernelRoute {
	var out []KernelRoute
	add := func(dst string, metric uint32, dev, gw string, tos int, src string) {
		r := KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix(dst), Metric: metric, Type: "unicast", Tos: tos, Hops: []KernelHop{{Dev: dev, Weight: 1}}}
		if gw != "" {
			r.Hops[0].Gw = netip.MustParseAddr(gw)
		}
		if src != "" {
			r.Src = netip.MustParsePrefix(src)
		}
		r.Key = routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
		out = append(out, r)
	}
	for _, dev := range []string{"eth0", "eth1", "eth2", "vlan12"} {
		add("fe80::/64", 256, dev, "", 0, "")
	}
	add("2001:db8:5::/48", 1024, "eth1", "2001:db8:a::1", 0, "2001:db8:a::/48")
	add("2001:db8:5::/48", 1024, "eth2", "2001:db8:b::1", 0, "2001:db8:b::/48")
	add("::/0", 1024, "eth1", "fe80::1", 0, "")
	add("2001:db8:70::/64", 256, "eth2", "", 0, "")
	add("198.51.100.0/24", 100, "eth1", "192.0.2.1", 0, "")
	add("198.51.100.0/24", 100, "eth1", "192.0.2.1", 16, "")
	add("0.0.0.0/0", 1000, "eth1", "192.0.2.2", 0, "")
	add("203.0.113.0/24", 0, "eth2", "", 0, "")
	return out
}

func routeName(r map[string]any) string {
	return fmt.Sprint(r["dst-address"], " ", r["dev"], " tos ", r["tos"], " from ", r["src"])
}

func twinRow(r *KernelRoute) map[string]any {
	src := ""
	if r.Src.IsValid() {
		src = r.Src.String()
	}
	return map[string]any{"dst-address": r.Dst.String(), "dev": r.Hops[0].Dev, "tos": r.Tos, "src": src}
}

// A-5402, lab 8 finding 2. A paged read of the route view, as the stream reads it (each route offered once a page, in
// the kernel's order, which is no order), lists every route exactly once, at every page size, though some share their
// table, destination and metric: the fe80::/64 routes of four interfaces and an IPv6 destination by two sources, and
// an IPv4 destination at two TOS values. The control is the whole read with no page edge, which lists them all.
func TestRouteViewPagesListTwinsOnce(t *testing.T) {
	routes := twinRoutes()
	want := map[string]bool{}
	for i := range routes {
		want[routeName(twinRow(&routes[i]))] = true
	}
	if len(want) != len(routes) {
		t.Fatalf("the test's own routes are not told apart: %d names for %d routes", len(want), len(routes))
	}
	rng := rand.New(rand.NewSource(7))
	for _, limit := range []int{1, 2, 3, 5, len(routes)} {
		t.Run("limit="+strconv.Itoa(limit), func(t *testing.T) {
			got := map[string]int{}
			after := ""
			for page := 0; page < 2*len(routes)+2; page++ {
				top, err := paging.NewTop(paging.Query{Limit: limit, After: after}, "_id")
				if err != nil {
					t.Fatal(err)
				}
				order := rng.Perm(len(routes))
				for _, i := range order {
					r := routes[i]
					offerRouteRow(top, routeRowBase("main", r.Dst, r.Metric), func() (KernelRoute, map[string]any, bool) {
						return r, twinRow(&r), true
					}, "main")
				}
				res := top.Result()
				for _, row := range res.Rows {
					got[routeName(row)]++
				}
				if !res.More {
					break
				}
				after = res.Next
			}
			for name := range want {
				if got[name] != 1 {
					t.Errorf("%s listed %d times, want once", name, got[name])
				}
			}
			for name, n := range got {
				if !want[name] {
					t.Errorf("%s listed %d times, which no route is", name, n)
				}
			}
		})
	}
}
