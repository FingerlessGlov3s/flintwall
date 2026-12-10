package netdev

// A row's own part of a route the kernel holds for several rows (A-5390..A-5393).
//
// Rows with the same table, destination and metric (and tos and source) are one kernel route, a next hop
// each: a lease's default and a configured default at the same distance are one multipath route. The
// reconcile wants it that way and keeps it so. A row's status is about the row: its own next hops, as the
// kernel has them, with the other rows' hops in that route named apart. A row whose gateways are the whole
// route (one row, or a row with several gateways alone) is shown as the route it is.

// rowSpec is the part of a merged route one row asked for: its own hops alone, with the route's key and
// everything else as they are. A route that is one row's, or not merged by hops (a nexthop object, a
// route with no hops such as a blackhole), is returned as it is.
func rowSpec(spec *RouteSpec, id string) *RouteSpec {
	if len(spec.Rows) < 2 || spec.NHID != 0 || len(spec.Hops) == 0 || len(spec.HopRows) != len(spec.Hops) {
		return spec
	}
	own := *spec
	own.Hops, own.HopRows = nil, nil
	for i := range spec.Hops {
		if spec.HopRows[i] == id {
			own.Hops = append(own.Hops, spec.Hops[i])
			own.HopRows = append(own.HopRows, id)
		}
	}
	if len(own.Hops) == 0 || len(own.Hops) == len(spec.Hops) {
		return spec // nothing of its own to tell apart, or every hop is its own
	}
	own.Rows = []string{id}
	return &own
}

// ownFlatHops are the hops a row's own part goes to the kernel as: each gateway written with its
// interface, as it is, and whatever the resolver made of the rest.
func ownFlatHops(own *RouteSpec, res Resolved) []FlatHop {
	var out []FlatHop
	for _, h := range own.Hops {
		if h.Dev != "" {
			out = append(out, FlatHop{Gw: h.Addr, Dev: h.Dev})
		}
	}
	return append(out, res.Hops...)
}

// rowKernelRoute finds a row's own hops among the kernel's routes with its key: the route the kernel
// keeps for the key and any it keeps beside it for another interface (IPv6, A-5361). The answer is the
// first of them with one of the row's hops, as the kernel has it (whole), the hops of it that are the
// row's, and the rest (another row's, in the same multipath route), each in the kernel's order. ok is false
// when no route has a hop of the row's.
func rowKernelRoute(cands []KernelRoute, want []FlatHop) (route KernelRoute, own, others []KernelHop, ok bool) {
	mine := func(h KernelHop) bool {
		for _, w := range want {
			if w.Dev == h.Dev && w.Gw == h.Gw {
				return true
			}
		}
		return false
	}
	for _, c := range cands {
		own, others = nil, nil
		for _, h := range c.Hops {
			if mine(h) {
				own = append(own, h)
			} else {
				others = append(others, h)
			}
		}
		if len(own) > 0 {
			return c, own, others, true
		}
	}
	return KernelRoute{}, nil, nil, false
}
