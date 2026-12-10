//go:build linux

package netdev

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
)

// routeViewMax is the most rows a route view answers at once with no destination to narrow it: a
// full table of both families is over a million rows, which is no answer to anyone, and the work to
// make them used to be quadratic. Past it the view refuses and says how to narrow.
const routeViewMax = 50000

// parseRouteViewQuery reads dst-address and table from a view query. table is a name or a number.
func parseRouteViewQuery(query map[string]string, names map[uint32]string, fam int) (routeViewQuery, error) {
	q := routeViewQuery{fam: fam}
	if v := query["dst-address"]; v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return q, recon.BadArg("dst-address", "E-NET-7", "dst-address %q is not a prefix", v)
		}
		q.dst = p.Masked()
		q.none = !q.wants(q.dst)
	}
	if v := query["table"]; v != "" {
		found := false
		for id, n := range names {
			if n == v {
				q.table, found = id, true
			}
		}
		if !found {
			if n, err := strconv.ParseUint(v, 10, 32); err == nil && n != 0 {
				q.table, found = uint32(n), true
			}
		}
		q.none = !found
	}
	return q, nil
}

// keep says which of the kernel's route messages are for the query's destination, by the raw bytes,
// so a dump of a full table builds no route it doesn't return. In doubt it keeps the message.
func (q routeViewQuery) keep() func(m []byte) bool {
	return func(m []byte) bool {
		if q.none {
			return false
		}
		if len(m) < 12 {
			return true
		}
		fam, dstLen := int(m[0]), int(m[1])
		if fam != unix.AF_INET && fam != unix.AF_INET6 {
			return true
		}
		if (fam == unix.AF_INET) != q.dst.Addr().Is4() || dstLen != q.dst.Bits() {
			return false
		}
		table := uint32(m[4])
		var dst netip.Addr
		rtAttrs(m[12:], func(typ uint16, v []byte) {
			switch typ {
			case unix.RTA_TABLE:
				if len(v) >= 4 {
					table = binary.NativeEndian.Uint32(v)
				}
			case unix.RTA_DST:
				dst, _ = netip.AddrFromSlice(v)
			}
		})
		if q.table != 0 && table != q.table {
			return false
		}
		if dstLen == 0 {
			return true // a default route has no destination attribute
		}
		return !dst.IsValid() || dst == q.dst.Addr()
	}
}

// routeSlot is a destination in a table, for the lowest metric there.
type routeSlot struct {
	table uint32
	dst   netip.Prefix
}

// routeViewRows makes the rows of a route view from the routes read, those the query
// matches. Whether a row is the active one for its destination is a lookup in an index made once,
// not a walk of every route for each row.
func routeViewRows(a *RoutesActual, names map[uint32]string, managed map[uint32]bool, q routeViewQuery) ([]map[string]any, error) {
	return routeViewRowsPaged(a, names, managed, q, nil)
}

// routeViewRowsPaged is routeViewRows, or with a page asked for the page alone: the rows are made one at a
// time and only the page is kept, so a table of hundreds of thousands is read in pages with no refusal and
// no list of every row (A-3477).
func routeViewRowsPaged(a *RoutesActual, names map[uint32]string, managed map[uint32]bool, q routeViewQuery, pr *recon.PageRequest) ([]map[string]any, error) {
	if q.none {
		return []map[string]any{}, nil
	}
	var top *paging.Top
	if pr != nil {
		var err error
		if top, err = paging.NewTop(pr.Query, "_id"); err != nil {
			return nil, err
		}
	}
	// The cap is on what the query lists, not on what was read: one table of a few routes is listed whatever the other
	// tables hold.
	if !q.narrow() && top == nil {
		listed := len(a.Routes) + len(a.Dups)
		if q.table != 0 || q.fam != 0 {
			listed = 0
			for _, r := range a.Routes {
				if (q.table == 0 || r.Table == q.table) && q.wants(r.Dst) {
					listed++
				}
			}
		}
		if listed > routeViewMax {
			return nil, fmt.Errorf("%w: %d routes, more than the %d listed at once; narrow them with dst-address (and table)", recon.ErrViewTooBig, listed, routeViewMax)
		}
	}
	low := make(map[routeSlot]uint32, len(a.Routes))
	for _, r := range a.Routes {
		s := routeSlot{r.Table, r.Dst}
		if m, ok := low[s]; !ok || r.Metric < m {
			low[s] = r.Metric
		}
	}
	// A route the kernel keeps beside another of the same key, on another interface, is a row of its own (N4).
	keys := sortedKeys(a.Routes)
	all := make([]KernelRoute, 0, len(keys)+len(a.Dups))
	for _, k := range keys {
		all = append(all, a.Routes[k])
	}
	all = append(all, a.Dups...)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Key != all[j].Key {
			return all[i].Key < all[j].Key
		}
		return routeDev(&all[i]) < routeDev(&all[j])
	})
	out := make([]map[string]any, 0, len(all))
	for i := range all {
		r := all[i]
		k := r.Key
		if q.narrow() && r.Dst != q.dst || q.table != 0 && r.Table != q.table || !q.wants(r.Dst) {
			continue
		}
		row := routeViewRow(&r, names, managed, a.Owned[k], r.Metric == low[routeSlot{r.Table, r.Dst}])
		if top != nil {
			row["_id"] = routeRowID(routeTableName(names, r.Table), &r)
			top.Add(row)
			continue
		}
		out = append(out, row)
	}
	if top != nil {
		res := top.Result()
		for _, r := range res.Rows {
			delete(r, "_id")
		}
		pr.Result, pr.Done = res, true
		return nil, nil
	}
	return out, nil
}

// routeDev is the interface of a route's first hop, for ordering routes that share a key.
func routeDev(r *KernelRoute) string {
	if len(r.Hops) > 0 {
		return r.Hops[0].Dev
	}
	return ""
}

// routeViewRow makes one row of the route view. owned says Flintwall's own record has the route; active says
// it has the lowest metric of its destination in its table.
func routeViewRow(r *KernelRoute, names map[uint32]string, managed map[uint32]bool, owned, active bool) map[string]any {
	table := names[r.Table]
	if table == "" {
		table = strconv.Itoa(int(r.Table))
	}
	origin := originOf(r.Proto, r.Metric)
	if r.Proto == protoStatic && !owned {
		origin = "external"
	}
	if managed[r.Table] || (r.Proto == protoManaged || r.Proto == protoPPP) && r.Metric == terminalMetric {
		origin = "managed"
	}
	gw, dev := "", ""
	if len(r.Hops) > 0 {
		dev = r.Hops[0].Dev
		if r.Hops[0].Gw.IsValid() {
			gw = r.Hops[0].Gw.String()
		}
	}
	row := map[string]any{"dst-address": r.Dst.String(), "type": r.Type, "table": table, "metric": r.Metric, "origin": origin, "dynamic": origin != "static",
		"installed": true, "active": active, "next-hops": hopWords(r), "ecmp": len(r.Hops) > 1, "kernel-scope": kernelScopeWord(r.Scope), "owner": "",
		"immediate-gw": gw, "immediate-interface": dev, "hop-interfaces": hopInterfaces(r)}
	if !active {
		row["inactive-reason"] = "higher-metric"
	}
	if r.PrefSrc.IsValid() {
		row["local-address"] = r.PrefSrc.String()
	}
	return row
}

// hopInterfaces is the interface of every next hop of a route, in the kernel's order and each once: the
// list a trigger's via-interface asks whether an interface is in (ROUTE-VIA-1). A hop the kernel marks
// dead (its interface is down) is not one: the kernel keeps it in the route, but nothing goes out by
// it. The list is never nil, so a route with no live hop has an empty list.
func hopInterfaces(r *KernelRoute) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, h := range r.Hops {
		if h.Dev != "" && h.Flags&flagDead == 0 && !seen[h.Dev] {
			seen[h.Dev] = true
			out = append(out, h.Dev)
		}
	}
	return out
}
