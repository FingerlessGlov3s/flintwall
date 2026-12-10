//go:build linux

package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// flushJobFor is what a withdrawn route's flush is for: the own addresses of the interfaces it went
// by, less those in a kept prefix, read now, when the route goes, so a DHCP or PPP address counts as a
// configured one (A-753). With snatOnly, the default (A-1302), it's only the addresses a source-nat
// rule translates to, in only: masquerade is the kernel's, which drops a mapping whose way out
// changed. The flush itself runs after the commit (A-1215).
func flushJobFor(devs []string, fam int, keep []netip.Prefix, only []addrRange, snatOnly bool, links map[string]LinkInfo) flushJob {
	var addrs []netip.Addr
	var errs []error
	for _, dev := range devs {
		l, ok := links[dev]
		if !ok {
			continue // gone with its addresses, and with them the connections' way back
		}
		list, err := netlink.AddrList(linkOf(l), netlink.FAMILY_ALL)
		if err != nil {
			errs = append(errs, fmt.Errorf("addresses of %s: %w", dev, err))
			continue
		}
		for _, a := range list {
			if a.IPNet == nil {
				continue
			}
			if x, ok := netip.AddrFromSlice(a.IPNet.IP); ok {
				addrs = append(addrs, x.Unmap())
			}
		}
	}
	targets := flushTargets(addrs, keep, fam)
	if snatOnly {
		targets = onlySNAT(targets, only)
	}
	return flushJob{Addrs: targets, Err: errors.Join(errs...)}
}

// flushKiller is how a run ends flows on Linux: through conntrack, within the run's deadline.
func flushKiller() flushKill {
	return func(ctx context.Context, targets []netip.Addr, progress func(flushProgress)) (int, error) {
		c, err := conntrack.Dial(nil)
		if err != nil {
			return 0, fmt.Errorf("conntrack: %w", err)
		}
		defer c.Close()
		return killNATedVia(ctx, ctReal{c}, targets, progress)
	}
}

// walkVictims walks the table one flow at a time and keeps only the flows pick says to end (A-2073).
// pick returns false for a flow it ends nothing for. It tells progress as it goes, stops when ctx
// ends, and says in the error what a clean run would not: a walk the kernel flagged as interrupted by
// table changes, flows it could not decode, and a dump that failed part way. What was found before
// any of those is still returned, so it can be ended.
func walkVictims(ctx context.Context, c ctConn, srcNATOnly bool, progress func(flushProgress), pick func(conntrack.Flow) bool) (victims []ctVictim, read int, errs []error) {
	total := c.Count()
	if progress != nil {
		progress(flushProgress{Total: total})
	}
	seen := 0
	visit := func(f conntrack.Flow) bool {
		if seen&0xff == 0 {
			if ctx.Err() != nil {
				return false
			}
			if progress != nil && seen > 0 {
				progress(flushProgress{Read: seen, Total: max(total, seen), Ended: 0})
			}
		}
		seen++
		if pick(f) {
			victims = append(victims, victimOf(f))
		}
		return true
	}
	info, err := c.Walk(srcNATOnly, visit)
	if err != nil && srcNATOnly && info.Seen == 0 {
		// The kernel refused the filter: walk the whole table, and the caller's test still holds.
		seen, victims = 0, nil
		info, err = c.Walk(false, visit)
	}
	if ctx.Err() != nil {
		errs = append(errs, fmt.Errorf("stopped after %d flows read: %w", seen, ctx.Err()))
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("conntrack dump: %w", err))
	}
	if info.Interrupted {
		errs = append(errs, fmt.Errorf("the connection table changed while it was read (the kernel flagged the dump as interrupted), so some flows may have been missed or read twice; %d flows read", info.Seen))
	}
	if info.Skipped > 0 {
		errs = append(errs, fmt.Errorf("%d connections could not be decoded and were left as they are: %w", info.Skipped, info.SkipErr))
	}
	return victims, seen, errs
}

// ctVictim is what a delete of a flow needs of it: its tuples, its id and its zone, a quarter of the
// size of the whole flow, as a run may hold a quarter of a million of them.
type ctVictim struct {
	orig, reply conntrack.Tuple
	id          uint32
	zone        uint16
}

func victimOf(f conntrack.Flow) ctVictim {
	return ctVictim{orig: f.TupleOrig, reply: f.TupleReply, id: f.ID, zone: f.Zone}
}

func (v ctVictim) flow() conntrack.Flow {
	return conntrack.Flow{ID: v.id, Zone: v.zone, TupleOrig: v.orig, TupleReply: v.reply}
}

// endFlows deletes the flows. One that went by itself meanwhile isn't an error.
func endFlows(ctx context.Context, c ctConn, flows []ctVictim, read int, progress func(flushProgress), n *int, errs *[]error) {
	for i, f := range flows {
		if i&0xff == 0 {
			if ctx.Err() != nil {
				*errs = append(*errs, fmt.Errorf("stopped after %d of %d connections ended: %w", *n, len(flows), ctx.Err()))
				return
			}
			if progress != nil {
				progress(flushProgress{Read: read, Total: read, Ended: *n})
			}
		}
		if err := c.Delete(f.flow()); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				continue
			}
			*errs = append(*errs, err)
			continue
		}
		*n++
	}
}

// flushResult is a run's count and error: the errors joined by their first, as before.
func flushResult(n int, errs []error) (int, error) {
	if len(errs) > 0 {
		return n, fmt.Errorf("%d connections ended, and %d problems: %w", n, len(errs), errors.Join(errs...))
	}
	return n, nil
}

// killNATedVia deletes every conntrack entry, both families, source-NATed to one of the addresses.
// One that went by itself meanwhile isn't an error. It stops when ctx ends, says how far it got, and
// tells progress as it goes (nil is no one).
func killNATedVia(ctx context.Context, c ctConn, targets []netip.Addr, progress func(flushProgress)) (int, error) {
	// The kernel leaves out what isn't source-NATed (5.15 and later; an older one ignores the
	// filter, and the check below still holds). Only the flows replying to a target are ended.
	victims, read, errs := walkVictims(ctx, c, true, progress, func(f conntrack.Flow) bool {
		return natedTo(f.Status.SrcNAT(), f.TupleReply.IP.DestinationAddress, targets)
	})
	n := 0
	endFlows(ctx, c, victims, read, progress, &n, &errs)
	if len(errs) == 0 && progress != nil {
		progress(flushProgress{Read: read, Total: read, Ended: n})
	}
	return flushResult(n, errs)
}

// flushMover is how a run ends flows by way out on Linux (A-1751).
func flushMover() flushMove {
	return func(ctx context.Context, sels []flowSel, progress func(flushProgress)) (int, error) {
		c, err := conntrack.Dial(nil)
		if err != nil {
			return 0, fmt.Errorf("conntrack: %w", err)
		}
		defer c.Close()
		awaitUnpinned(ctx, sels, sourceRuleThere, 100*time.Millisecond, 10*time.Second)
		w := newWayOut()
		defer w.close()
		return killMoved(ctx, ctReal{c}, sels, w.of, progress)
	}
}

// awaitUnpinned waits, at most limit, for the source rules of a withdrawal's routed prefixes to go,
// so the flows it ends find the next WAN with their next packet. One still there after that is left
// to the guard, which drops what it sends by the next WAN untranslated.
func awaitUnpinned(ctx context.Context, sels []flowSel, there func(netip.Prefix) bool, every, limit time.Duration) {
	end := time.Now().Add(limit)
	for _, s := range sels {
		if !s.Unpinned {
			continue
		}
		for _, p := range s.Prefixes {
			for there(p) && time.Now().Before(end) && ctx.Err() == nil {
				time.Sleep(every)
			}
		}
	}
}

// sourceRuleThere says whether the kernel has a rule from exactly this prefix.
func sourceRuleThere(p netip.Prefix) bool {
	fam := netlink.FAMILY_V4
	if p.Addr().Is6() {
		fam = netlink.FAMILY_V6
	}
	rules, err := netlink.RuleList(fam)
	if err != nil {
		return false
	}
	for _, r := range rules {
		if r.Src == nil {
			continue
		}
		ones, _ := r.Src.Mask.Size()
		if a, ok := netip.AddrFromSlice(r.Src.IP); ok && netip.PrefixFrom(a.Unmap(), ones) == p {
			return true
		}
	}
	return false
}

// wayFunc says which interface the kernel would send a flow's next packet out of now: from its
// original source to its original destination, with its mark. ok false with no error is no route at
// all, which the kernel said so. An error is that the lookup failed for another reason, and says
// nothing about the flow's way out.
type wayFunc func(src, dst netip.Addr, mark uint32) (dev string, ok bool, err error)

// killMoved deletes every conntrack entry a selector picks: at once for a withdrawal, and for a move
// back only when the flow's way out now is none of the selector's own. A flow that went by itself
// meanwhile isn't an error. The table is walked a flow at a time (A-2073).
func killMoved(ctx context.Context, c ctConn, sels []flowSel, way wayFunc, progress func(flushProgress)) (int, error) {
	untranslated := slices.ContainsFunc(sels, func(s flowSel) bool { return !s.NAT })
	left := 0 // flows whose way out could not be read, and which were left as they are
	var leftErr error
	victims, read, errs := walkVictims(ctx, c, !untranslated, progress, func(f conntrack.Flow) bool {
		end, werr := movedFlowEnds(f, sels, way)
		if werr != nil {
			left++
			leftErr = werr
		}
		return end
	})
	n := 0
	endFlows(ctx, c, victims, read, progress, &n, &errs)
	if left > 0 {
		errs = append(errs, fmt.Errorf("%d connections were left as they are because their way out could not be read: %w", left, leftErr))
	}
	if len(errs) == 0 && progress != nil {
		progress(flushProgress{Read: read, Total: read, Ended: n})
	}
	return flushResult(n, errs)
}

// movedFlowEnds says whether the selectors end a flow. An error is that its way out could not be
// read: the flow is left, and the run says so. Not knowing is not "no route": a netlink error in a
// busy failover must not end a flow that should stay.
func movedFlowEnds(f conntrack.Flow, sels []flowSel, way wayFunc) (bool, error) {
	src, dst := f.TupleOrig.IP.SourceAddress.Unmap(), f.TupleOrig.IP.DestinationAddress.Unmap()
	for _, s := range sels {
		if !s.picks(f.Status.SrcNAT(), src, f.TupleReply.IP.DestinationAddress) {
			continue
		}
		if !s.Lookup {
			return true, nil
		}
		dev, ok, werr := way(src, dst, f.Mark)
		if werr != nil {
			return false, werr
		}
		if !ok || !slices.Contains(s.Stay, dev) {
			return true, nil
		}
	}
	return false, nil
}

// wayOut asks the kernel's routing for a flow's way out, as a forwarded packet: from the interface its
// source is on, so policy rules by source, interface and mark apply, or as the box's own when the
// source is one of its addresses. Answers are kept for the run, as many flows share them.
type wayOut struct {
	cache *wayCache
	h     *netlink.Handle // one socket for the run, not one for each lookup
}

func newWayOut() *wayOut {
	w := &wayOut{cache: newWayCache(maxWayCache)}
	if h, err := netlink.NewHandle(unix.NETLINK_ROUTE); err == nil {
		w.h = h
	}
	return w
}

func (w *wayOut) close() {
	if w.h != nil {
		w.h.Close()
	}
}

func (w *wayOut) linkByIndex(i int) (netlink.Link, error) {
	if w.h != nil {
		return w.h.LinkByIndex(i)
	}
	return netlink.LinkByIndex(i)
}

func (w *wayOut) routeGet(dst []byte, o *netlink.RouteGetOptions) ([]netlink.Route, error) {
	if w.h != nil {
		return w.h.RouteGetWithOptions(dst, o)
	}
	return netlink.RouteGetWithOptions(dst, o)
}

func (w *wayOut) of(src, dst netip.Addr, mark uint32) (string, bool, error) {
	k := wayKey{src, dst, mark}
	if a, ok := w.cache.answer(k); ok {
		return a.dev, a.ok, nil
	}
	iif, local := w.inIface(src)
	o := &netlink.RouteGetOptions{SrcAddr: src.AsSlice(), Mark: mark}
	if !local && iif != "" {
		o.Iif = iif
	}
	a := wayAnswer{}
	rs, err := w.routeGet(dst.AsSlice(), o)
	switch {
	case err == nil && len(rs) > 0 && rs[0].LinkIndex > 0:
		l, lerr := w.linkByIndex(rs[0].LinkIndex)
		if lerr != nil {
			return "", false, lerr // the interface went between the two calls
		}
		a = wayAnswer{dev: l.Attrs().Name, ok: true}
	case err == nil:
		// An answer with no interface: nowhere to go.
	case noRoute(err):
	default:
		return "", false, err
	}
	w.cache.keep(k, a)
	return a.dev, a.ok, nil
}

// noRoute says whether a route lookup's error is the kernel's answer that there is none: a
// network or host that is unreachable, or a prohibited route. Any other error is a failure of the
// lookup.
func noRoute(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.EACCES)
}

// inIface is the interface a source is reached by, which a forwarded packet from it came in on, and
// whether it's the box's own.
func (w *wayOut) inIface(src netip.Addr) (string, bool) {
	if d, ok := w.cache.source(src); ok {
		return d.dev, d.local
	}
	dev, local := "", false
	if rs, err := w.routeGet(src.AsSlice(), nil); err == nil && len(rs) > 0 {
		if rs[0].Type == unix.RTN_LOCAL {
			local = true
		} else if l, err := w.linkByIndex(rs[0].LinkIndex); err == nil {
			dev = l.Attrs().Name
		}
	}
	w.cache.keepSource(src, wayIn{dev, local})
	return dev, local
}
