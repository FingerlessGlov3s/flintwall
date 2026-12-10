//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Routes are written and read here, in rtnetlink's own form, as the netlink library has no
// source prefix, preference or expiry, and drops them when it reads (A-192). The rest is what
// the library wrote, in the same order.

const (
	rtaSrc     = 2
	rtaPref    = 20
	rtaExpires = 23
)

// rtCacheInfo's rta_expires, in clock ticks of 100 a second, as the kernel reports it.
const cacheInfoExpiresAt = 8

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

// writeRoute adds or replaces one route.
func writeRoute(d *RouteSpec, res *Resolved, links map[string]LinkInfo) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK)
	msg := nl.NewRtMsg()
	fam := unix.AF_INET
	if d.Dst.Addr().Is6() {
		fam = unix.AF_INET6
	}
	msg.Family = uint8(fam)
	msg.Dst_len = uint8(d.Dst.Bits())
	msg.Protocol = d.Proto
	msg.Type = uint8(typeNumber(d.Type))
	msg.Tos = uint8(d.Tos)
	msg.Scope = unix.RT_SCOPE_UNIVERSE
	var attrs []*nl.RtAttr
	attrs = append(attrs, nl.NewRtAttr(unix.RTA_DST, addrBytes(d.Dst.Addr())))
	if d.Src.IsValid() && d.Src.Bits() > 0 {
		msg.Src_len = uint8(d.Src.Bits())
		attrs = append(attrs, nl.NewRtAttr(rtaSrc, addrBytes(d.Src.Addr())))
	}
	if d.PrefSrc.IsValid() {
		attrs = append(attrs, nl.NewRtAttr(unix.RTA_PREFSRC, addrBytes(d.PrefSrc)))
	}
	if d.NHID != 0 {
		// Through a nexthop object: it says where, and the route only names it (A-203).
		attrs = append(attrs, nl.NewRtAttr(rtaNHID, u32(int64(d.NHID))))
		if d.ScopeSet {
			msg.Scope = uint8(d.KernelScope)
		}
	} else if d.Type == "unicast" {
		onlink := uint32(0)
		if d.Onlink {
			onlink = unix.RTNH_F_ONLINK
		}
		if len(res.Hops) == 1 {
			h := res.Hops[0]
			l, ok := links[h.Dev]
			if !ok {
				return fmt.Errorf("no interface %s", h.Dev)
			}
			if h.Gw.IsValid() {
				attrs = append(attrs, nl.NewRtAttr(unix.RTA_GATEWAY, addrBytes(h.Gw)))
				msg.Flags = onlink
			} else {
				msg.Scope = unix.RT_SCOPE_LINK
			}
			attrs = append(attrs, nl.NewRtAttr(unix.RTA_OIF, u32(int64(l.Index))))
		} else {
			msg.Scope = unix.RT_SCOPE_LINK
			var buf []byte
			for _, h := range res.Hops {
				l, ok := links[h.Dev]
				if !ok {
					return fmt.Errorf("no interface %s", h.Dev)
				}
				rtnh := &nl.RtNexthop{RtNexthop: unix.RtNexthop{Hops: uint8(h.Weight - 1), Ifindex: int32(l.Index)}}
				if h.Gw.IsValid() {
					rtnh.Flags = uint8(onlink)
					rtnh.Children = []nl.NetlinkRequestData{nl.NewRtAttr(unix.RTA_GATEWAY, addrBytes(h.Gw))}
					msg.Scope = unix.RT_SCOPE_UNIVERSE // link scope is only for a route with no gateway at all
				}
				buf = append(buf, rtnh.Serialize()...)
			}
			attrs = append(attrs, nl.NewRtAttr(unix.RTA_MULTIPATH, buf))
		}
		if d.ScopeSet {
			msg.Scope = uint8(d.KernelScope)
		}
	}
	if d.Table >= 256 {
		msg.Table = unix.RT_TABLE_UNSPEC
		attrs = append(attrs, nl.NewRtAttr(unix.RTA_TABLE, u32(int64(d.Table))))
	} else {
		msg.Table = uint8(d.Table)
	}
	if d.Metric > 0 {
		attrs = append(attrs, nl.NewRtAttr(unix.RTA_PRIORITY, u32(int64(d.Metric))))
	}
	if d.Realm > 0 {
		attrs = append(attrs, nl.NewRtAttr(unix.RTA_FLOW, u32(int64(d.Realm))))
	}
	if d.Pref != "" && fam == unix.AF_INET6 {
		attrs = append(attrs, nl.NewRtAttr(rtaPref, u8(int64(routePrefs[d.Pref]))))
	}
	if d.Expires > 0 {
		attrs = append(attrs, nl.NewRtAttr(rtaExpires, u32(int64(d.Expires))))
	}
	metrics := nl.NewRtAttr(unix.RTA_METRICS, nil)
	n := 0
	if d.MTU > 0 {
		metrics.AddRtAttr(rtaxMTU, u32(int64(d.MTU)))
		n++
	}
	if d.MTULock {
		metrics.AddRtAttr(rtaxLock, u32(1<<rtaxMTU))
		n++
	}
	if d.AdvMSS > 0 {
		metrics.AddRtAttr(rtaxAdvMSS, u32(int64(d.AdvMSS)))
		n++
	}
	for rtax := 1; rtax <= rtaxFastOpenNC; rtax++ {
		if v, ok := d.Metrics[rtax]; ok && managedRTAX(rtax) {
			metrics.AddRtAttr(rtax, u32(int64(v)))
			n++
		}
	}
	if d.Congctl != "" {
		metrics.AddRtAttr(rtaxCCAlgo, nl.ZeroTerminated(d.Congctl))
		n++
	}
	if n > 0 {
		attrs = append(attrs, metrics)
	}
	req.AddData(msg)
	for _, a := range attrs {
		req.AddData(a)
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// dumpRoutes reads every route of a family, in every table.
func dumpRoutes(fam int, byIndex map[int]string) ([]KernelRoute, error) {
	return dumpRoutesWhere(fam, byIndex, nil, nil)
}

// dumpRoutesWhere reads the routes of a family that keep accepts, by their raw message, so the
// others cost no parsing. A nil keep takes all.
func dumpRoutesWhere(fam int, byIndex map[int]string, keep func(m []byte) bool, b *readBudget) ([]KernelRoute, error) {
	if keep != nil {
		return dumpRoutesKept(fam, byIndex, keep, b)
	}
	var msgs [][]byte
	var err error
	for try := 0; try < 5 && !b.over(); try++ {
		req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
		m := nl.NewRtMsg()
		m.Family = uint8(fam)
		m.Table = unix.RT_TABLE_UNSPEC
		m.Protocol, m.Scope, m.Type = 0, 0, 0
		req.AddData(m)
		msgs, err = req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		b.sawInterrupt()
	}
	if b.over() {
		return nil, errReadOver
	}
	if err != nil {
		return nil, fmt.Errorf("reading routes: %w", err)
	}
	return parseRoutes(msgs, fam, byIndex, keep), nil
}

// dumpRoutesKept is dumpRoutesWhere for a read that keeps few of a big table's routes (the defaults,
// a pass's lean read, A-1360): each message is looked at as it arrives and only the kept ones are
// parsed, so the dump's copy of a full table, a message per route, is never held at once.
func dumpRoutesKept(fam int, byIndex map[int]string, keep func(m []byte) bool, b *readBudget) ([]KernelRoute, error) {
	var out []KernelRoute
	var err error
	for try := 0; try < 5 && !b.over(); try++ {
		out = out[:0]
		req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
		m := nl.NewRtMsg()
		m.Family = uint8(fam)
		m.Table = unix.RT_TABLE_UNSPEC
		m.Protocol, m.Scope, m.Type = 0, 0, 0
		req.AddData(m)
		err = req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
			if b.over() {
				return false // the rest of the dump is read and thrown away
			}
			if keep(msg) {
				if kr, ok := parseRoute(msg, fam, byIndex); ok {
					out = append(out, kr)
				}
			}
			return true
		})
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		b.sawInterrupt()
	}
	if b.over() {
		return nil, errReadOver
	}
	if err != nil {
		return nil, fmt.Errorf("reading routes: %w", err)
	}
	return out, nil
}

// errReadOver is what a read ends with when its budget is spent; readLimited turns it into the view's error.
var errReadOver = errors.New("the read's time is spent")

// parseRoutes reads the messages of a dump that keep accepts.
func parseRoutes(msgs [][]byte, fam int, byIndex map[int]string, keep func(m []byte) bool) []KernelRoute {
	var out []KernelRoute
	if keep == nil {
		out = make([]KernelRoute, 0, len(msgs))
	}
	for _, m := range msgs {
		if keep != nil && !keep(m) {
			continue
		}
		kr, ok := parseRoute(m, fam, byIndex)
		if ok {
			out = append(out, kr)
		}
	}
	return out
}

func addrOf(b []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(b)
	return a
}

func parseRoute(m []byte, fam int, byIndex map[int]string) (KernelRoute, bool) {
	if len(m) < 12 {
		return KernelRoute{}, false
	}
	dstLen, srcLen, tos, table := int(m[1]), int(m[2]), int(m[3]), uint32(m[4])
	kr := KernelRoute{Tos: tos, Proto: m[5], Scope: int(m[6]), Type: typeWord(int(m[7])), Flags: int(binary.NativeEndian.Uint32(m[8:12])), Pref: -1}
	attrs, err := nl.ParseRouteAttr(m[12:])
	if err != nil {
		return KernelRoute{}, false
	}
	zero := netip.IPv4Unspecified()
	if fam == unix.AF_INET6 {
		zero = netip.IPv6Unspecified()
	}
	dst, src := zero, netip.Addr{}
	var oif int
	var gw netip.Addr
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type {
		case unix.RTA_DST:
			dst = addrOf(v)
		case rtaSrc:
			src = addrOf(v)
		case unix.RTA_TABLE:
			table = nativeU32(v)
		case unix.RTA_PRIORITY:
			kr.Metric = nativeU32(v)
		case unix.RTA_PREFSRC:
			kr.PrefSrc = addrOf(v)
		case unix.RTA_GATEWAY:
			gw = addrOf(v)
		case unix.RTA_OIF:
			oif = int(nativeU32(v))
		case unix.RTA_FLOW:
			kr.Realm = nativeU32(v)
		case rtaNHID:
			kr.NHID = nativeU32(v)
		case rtaPref:
			if len(v) > 0 {
				kr.Pref = int(v[0])
			}
		case unix.RTA_CACHEINFO:
			if len(v) >= cacheInfoExpiresAt+4 {
				// Ticks of 100 a second, rounded up, as a route that expires this second still has one.
				t := int32(binary.NativeEndian.Uint32(v[cacheInfoExpiresAt:]))
				if t > 0 {
					kr.ExpiresLeft = int((t + 99) / 100)
				}
			}
		case unix.RTA_METRICS:
			ms, err := nl.ParseRouteAttr(v)
			if err != nil {
				continue
			}
			for _, x := range ms {
				switch int(x.Attr.Type) {
				case rtaxMTU:
					kr.MTU = int(nativeU32(x.Value))
				case rtaxAdvMSS:
					kr.AdvMSS = int(nativeU32(x.Value))
				case rtaxLock:
					kr.Locks = nativeU32(x.Value)
				case rtaxCCAlgo:
					kr.Congctl = ifName(x.Value)
				default:
					if kr.Metrics == nil {
						kr.Metrics = map[int]uint32{}
					}
					kr.Metrics[int(x.Attr.Type)] = nativeU32(x.Value)
				}
			}
		case unix.RTA_MULTIPATH:
			for b := v; len(b) >= 8; {
				l := int(binary.NativeEndian.Uint16(b))
				if l < 8 || l > len(b) {
					break
				}
				hop := KernelHop{Flags: int(b[2]), Weight: int(b[3]) + 1, Dev: byIndex[int(int32(binary.NativeEndian.Uint32(b[4:8])))]}
				if sub, err := nl.ParseRouteAttr(b[8:l]); err == nil {
					for _, s := range sub {
						if s.Attr.Type == unix.RTA_GATEWAY {
							hop.Gw = addrOf(s.Value)
						}
					}
				}
				kr.Hops = append(kr.Hops, hop)
				b = b[(l+3)&^3:]
			}
		}
	}
	kr.Table = table
	kr.Dst = netip.PrefixFrom(dst, dstLen)
	if src.IsValid() {
		kr.Src = netip.PrefixFrom(src, srcLen)
	}
	if len(kr.Hops) == 0 && kr.Type == "unicast" {
		kr.Hops = []KernelHop{{Gw: gw, Dev: byIndex[oif], Weight: 1, Flags: kr.Flags}}
	}
	return kr, true
}

// removeRoute deletes one route, by everything the kernel keys it on.
func removeRoute(got KernelRoute) error {
	req := nl.NewNetlinkRequest(unix.RTM_DELROUTE, unix.NLM_F_ACK)
	msg := nl.NewRtDelMsg()
	fam := unix.AF_INET
	if got.Dst.Addr().Is6() {
		fam = unix.AF_INET6
	}
	msg.Family = uint8(fam)
	msg.Dst_len = uint8(got.Dst.Bits())
	msg.Tos = uint8(got.Tos)
	msg.Type = uint8(typeNumber(got.Type))
	msg.Scope = unix.RT_SCOPE_NOWHERE
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(unix.RTA_DST, addrBytes(got.Dst.Addr())))
	if got.Src.IsValid() && got.Src.Bits() > 0 {
		msg.Src_len = uint8(got.Src.Bits())
		req.AddData(nl.NewRtAttr(rtaSrc, addrBytes(got.Src.Addr())))
	}
	if got.Table >= 256 {
		msg.Table = unix.RT_TABLE_UNSPEC
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, u32(int64(got.Table))))
	} else {
		msg.Table = uint8(got.Table)
	}
	if got.Metric > 0 {
		req.AddData(nl.NewRtAttr(unix.RTA_PRIORITY, u32(int64(got.Metric))))
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// listRoutesFams is listRoutesWhere for the families named, 4 or 6, and nothing of the other.
func listRoutesFams(links map[string]LinkInfo, keep func(m []byte) bool, fams []int, b *readBudget) ([]KernelRoute, error) {
	byIndex := map[int]string{}
	for n, l := range links {
		byIndex[l.Index] = n
	}
	var out []KernelRoute
	for _, f := range fams {
		fam := unix.AF_INET
		if f == 6 {
			fam = unix.AF_INET6
		}
		list, err := dumpRoutesWhere(fam, byIndex, keep, b)
		if err != nil {
			return nil, err
		}
		out = appendKeyed(out, list)
	}
	return out, nil
}

// listRoutesFamsTable is listRoutesFams for a read that wants one table (0: any), asking the kernel
// for that table alone with a strict dump and a table attribute, so a big table beside it (or beside
// the wanted one) is never serialised (ROUTE-READ-KERNEL-FILTER-1, A-2821). The keep function still
// applies to each message, so what comes back is what listRoutesFams would give; a kernel or a
// family that refuses the strict dump gets the plain one.
func listRoutesFamsTable(links map[string]LinkInfo, keep func(m []byte) bool, fams []int, table uint32, b *readBudget) ([]KernelRoute, error) {
	if table == 0 || keep == nil {
		return listRoutesFams(links, keep, fams, b)
	}
	byIndex := map[int]string{}
	for n, l := range links {
		byIndex[l.Index] = n
	}
	var out []KernelRoute
	for _, f := range fams {
		fam := unix.AF_INET
		if f == 6 {
			fam = unix.AF_INET6
		}
		list, err := dumpRoutesTable(fam, table, byIndex, keep, b)
		if errors.Is(err, errReadOver) {
			return nil, err
		}
		if err != nil {
			list, err = dumpRoutesKept(fam, byIndex, keep, b)
			if err != nil {
				return nil, err
			}
		}
		out = appendKeyed(out, list)
	}
	return out, nil
}

// dumpRoutesTable is dumpRoutesKept with the kernel's own filter: the socket has strict checking
// on, and the request carries the table, so only that table's routes are sent. Any error means
// the plain dump should be used (an old kernel, an IPv4 table that does not exist).
func dumpRoutesTable(fam int, table uint32, byIndex map[int]string, keep func(m []byte) bool, b *readBudget) ([]KernelRoute, error) {
	s, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	if err := unix.SetsockoptInt(s.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1); err != nil {
		return nil, err
	}
	sh := &nl.SocketHandle{Socket: s}
	var out []KernelRoute
	for try := 0; try < 5 && !b.over(); try++ {
		out = out[:0]
		req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
		req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: sh}
		m := nl.NewRtMsg()
		m.Family = uint8(fam)
		// NewRtMsg's protocol, scope and type are filters to a strict dump: only the plain dump ignores them.
		m.Protocol, m.Scope, m.Type = 0, 0, 0
		req.AddData(m)
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, u32(int64(table))))
		err = req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
			if b.over() {
				return false
			}
			if keep(msg) {
				if kr, ok := parseRoute(msg, fam, byIndex); ok {
					out = append(out, kr)
				}
			}
			return true
		})
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		b.sawInterrupt()
	}
	if b.over() {
		return nil, errReadOver
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}
