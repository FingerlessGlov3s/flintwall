package netdev

import (
	"fmt"
	"net/netip"
	"strconv"

	"flintwall.org/flintwall/internal/paging"
)

// routeRowBase is the start of a route view row's identity: its table, destination and metric, which a route
// message names before it is parsed. It ends with the separator, so it is a prefix of every identity under it.
func routeRowBase(table string, dst netip.Prefix, metric uint32) string {
	return fmt.Sprintf("%s|%s|%010d|", table, dst, metric)
}

// routeRowID is a route view row's identity, the cursor's key: the base, then what else tells apart routes the kernel
// keeps under one table, destination and metric (an IPv4 route's TOS, an IPv6 route's source prefix, and the
// interface and gateway of its first hop: the kernel keeps an IPv6 route for each interface, such as fe80::/64 on
// every port). Two rows with the same identity would be one row to a cursor, and a page edge between them would skip
// one (A-5402).
func routeRowID(table string, r *KernelRoute) string {
	dev, gw := "", ""
	if len(r.Hops) > 0 {
		dev = r.Hops[0].Dev
		if r.Hops[0].Gw.IsValid() {
			gw = r.Hops[0].Gw.String()
		}
	}
	src := ""
	if r.Src.IsValid() && r.Src.Bits() > 0 {
		src = r.Src.String()
	}
	rest := strconv.Itoa(r.Tos) + "|" + src + "|" + dev + "|" + gw
	return routeRowBase(table, r.Dst, r.Metric) + rest
}

// routeTableName is the name a table has in the view: its configured name, or its number.
func routeTableName(names map[uint32]string, id uint32) string {
	if n := names[id]; n != "" {
		return n
	}
	return strconv.Itoa(int(id))
}

// offerRouteRow offers one route to a page read as a stream: the base of its identity decides first whether it could
// be in the page at all, and only then is the route built (by build) and given its whole identity. build returns false
// for a message that is not a route.
func offerRouteRow(top *paging.Top, base string, build func() (KernelRoute, map[string]any, bool), table string) {
	if !top.WantsIdentityPrefix(base) {
		return
	}
	r, row, ok := build()
	if !ok {
		return
	}
	row["_id"] = routeRowID(table, &r)
	top.Add(row)
}
