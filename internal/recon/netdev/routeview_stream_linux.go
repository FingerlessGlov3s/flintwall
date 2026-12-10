//go:build linux

package netdev

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
)

// streamRouteView answers a paged read of the route view straight from the kernel's dump: the dump is read twice,
// message by message, and nothing of the table is kept but the page. The first read finds the lowest metric of each
// destination in each table (the active route), which is one small entry per destination; the second makes a
// row of each route as it goes by and hands it to the page's top-N, which drops it unless it belongs to the page.
// So the core's memory for a read of a table of hundreds of thousands of routes is the page, plus about fifty
// bytes a destination, and not the whole table as routes (A-3550). The kernel's table may change between the two
// reads; a dump the kernel says it interrupted is read again from the start, and the whole read has the
// route view's time budget.
func (s *Routes) streamRouteView(links map[string]LinkInfo, names map[uint32]string, managed map[uint32]bool, q routeViewQuery, pr *recon.PageRequest) error {
	if !s.k.viewReading.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: the last read of the kernel's routing table is still finishing: try again in a moment", recon.ErrViewChanging)
	}
	defer s.k.viewReading.Store(false)
	byIndex := map[int]string{}
	for n, l := range links {
		byIndex[l.Index] = n
	}
	owned := map[string]bool{}
	s.k.read(func(st *record) {
		for k := range st.Routes {
			owned[k] = true
		}
	})
	b := &readBudget{until: time.Now().Add(routeViewReadLimit)}
	var res paging.Result
	var err error
	for try := 0; try < 5; try++ {
		res, err = streamRouteViewOnce(byIndex, names, managed, owned, q, pr, b)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		b.sawInterrupt()
	}
	if b.over() || errors.Is(err, errReadOver) {
		return b.overError(routeViewReadLimit)
	}
	if err != nil {
		return fmt.Errorf("reading routes: %w", err)
	}
	pr.Result, pr.Done = res, true
	return nil
}

// destKey is a destination in a table, small enough to hold a million of.
type destKey struct {
	table uint32
	addr  [16]byte
	bits  uint8
}

func streamRouteViewOnce(byIndex map[int]string, names map[uint32]string, managed map[uint32]bool, owned map[string]bool, q routeViewQuery, pr *recon.PageRequest, b *readBudget) (paging.Result, error) {
	top, err := paging.NewTop(pr.Query, "_id")
	if err != nil {
		return paging.Result{}, err
	}
	if q.none {
		return top.Result(), nil
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		if q.fam != 0 && (q.fam == 4) != (fam == unix.AF_INET) {
			continue
		}
		low := map[destKey]uint32{}
		// Pass one: the lowest metric of each destination, read from the raw message.
		err := dumpEach(fam, b, func(m []byte) {
			table, dst, metric, ok := rawSlot(m)
			if !ok || table == tableLocal || q.table != 0 && table != q.table {
				return
			}
			k := slotOf(table, dst)
			if cur, seen := low[k]; !seen || metric < cur {
				low[k] = metric
			}
		})
		if err != nil {
			return paging.Result{}, err
		}
		// Pass two: a row for each route, kept only if it is in the page.
		err = dumpEach(fam, b, func(m []byte) {
			table, dst, metric, ok := rawSlot(m)
			if !ok || table == tableLocal || q.table != 0 && table != q.table {
				return
			}
			// In the default order a route's place is known, up to the routes that share its key, from the raw message:
			// one that cannot be in the page is not parsed, which is nearly all of a big table, and no garbage is made of
			// it. Those that share the key are all built, so a page edge between two of them skips neither (A-5402).
			tname := routeTableName(names, table)
			offerRouteRow(top, routeRowBase(tname, dst, metric), func() (KernelRoute, map[string]any, bool) {
				r, ok := parseRoute(m, fam, byIndex)
				if !ok {
					return KernelRoute{}, nil, false
				}
				key := routeKeyFull(r.Table, r.Dst, r.Metric, r.Tos, r.Src)
				return r, routeViewRow(&r, names, managed, owned[key], r.Metric == low[slotOf(table, dst)]), true
			}, tname)
		})
		if err != nil {
			return paging.Result{}, err
		}
	}
	res := top.Result()
	for _, r := range res.Rows {
		delete(r, "_id")
	}
	return res, nil
}

// slotOf is the key of a destination in a table.
func slotOf(table uint32, dst netip.Prefix) destKey {
	return destKey{table: table, addr: dst.Addr().As16(), bits: uint8(dst.Bits())}
}

// rawSlot reads a route message's table, destination and metric without building the route.
func rawSlot(m []byte) (table uint32, dst netip.Prefix, metric uint32, ok bool) {
	if len(m) < 12 {
		return 0, netip.Prefix{}, 0, false
	}
	fam, dstLen := int(m[0]), int(m[1])
	table = uint32(m[4])
	zero := netip.IPv4Unspecified()
	if fam == unix.AF_INET6 {
		zero = netip.IPv6Unspecified()
	}
	addr := zero
	rtAttrs(m[12:], func(typ uint16, v []byte) {
		switch typ {
		case unix.RTA_TABLE:
			table = nativeU32(v)
		case unix.RTA_DST:
			addr = addrOf(v)
		case unix.RTA_PRIORITY:
			metric = nativeU32(v)
		}
	})
	return table, netip.PrefixFrom(addr, dstLen), metric, true
}

// dumpEach dumps one family's routes and calls visit for each message, none kept. A spent budget ends it.
func dumpEach(fam int, b *readBudget, visit func(m []byte)) error {
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	m := nl.NewRtMsg()
	m.Family = uint8(fam)
	m.Table = unix.RT_TABLE_UNSPEC
	m.Protocol, m.Scope, m.Type = 0, 0, 0
	req.AddData(m)
	over := false
	err := req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
		if b.over() {
			over = true
			return false // the rest of the dump is read and thrown away
		}
		visit(msg)
		return true
	})
	if over {
		return errReadOver
	}
	return err
}
