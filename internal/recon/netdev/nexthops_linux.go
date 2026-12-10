//go:build linux

package netdev

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Nexthop objects are written and read in rtnetlink's own form, as the netlink library has none
// (A-203).

const (
	rtmNewNexthop = 104
	rtmDelNexthop = 105
	rtmGetNexthop = 106
)

type rawData []byte

func (r rawData) Len() int          { return len(r) }
func (r rawData) Serialize() []byte { return r }

func nhHeader(family, scope, proto uint8, flags uint32) rawData {
	b := make([]byte, 8)
	b[0], b[1], b[2] = family, scope, proto
	binary.NativeEndian.PutUint32(b[4:], flags)
	return b
}

// dumpNexthops reads every nexthop object the kernel has, with each group's packet counts if
// stats is set.
func dumpNexthops(links map[string]LinkInfo, stats bool) (map[uint32]KernelNexthop, error) {
	byIndex := map[int]string{}
	for n, l := range links {
		byIndex[l.Index] = n
	}
	var msgs [][]byte
	var err error
	for try := 0; try < 5; try++ {
		req := nl.NewNetlinkRequest(rtmGetNexthop, unix.NLM_F_DUMP)
		req.AddData(nhHeader(unix.AF_UNSPEC, 0, 0, 0))
		if stats {
			req.AddData(nl.NewRtAttr(nhaOpFlags, u32(nhOpDumpStats)))
		}
		msgs, err = req.Execute(unix.NETLINK_ROUTE, rtmNewNexthop)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		switch dumpFallback(err, stats) {
		case "without-stats":
			return dumpNexthops(links, false)
		case "none":
			return map[uint32]KernelNexthop{}, nil // a kernel with no nexthop objects has none
		}
		return nil, fmt.Errorf("reading nexthops: %w", err)
	}
	out := map[uint32]KernelNexthop{}
	for _, m := range msgs {
		if len(m) < 8 {
			continue
		}
		k := KernelNexthop{Scope: m[1], Proto: m[2], Flags: binary.NativeEndian.Uint32(m[4:8])}
		switch m[0] {
		case unix.AF_INET:
			k.Family = 4
		case unix.AF_INET6:
			k.Family = 6
		}
		attrs, err := nl.ParseRouteAttr(m[8:])
		if err != nil {
			continue
		}
		for _, a := range attrs {
			v := a.Value
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case nhaID:
				k.ID = nativeU32(v)
			case nhaGateway:
				k.Gateway, _ = netip.AddrFromSlice(v)
			case nhaOIF:
				k.Dev = byIndex[int(nativeU32(v))]
			case nhaBlackhole:
				k.Blackhole = true
			case nhaFDB:
				k.FDB = true
			case nhaGroupType:
				k.GroupType = int(nativeU16(v))
			case nhaGroup:
				for b := v; len(b) >= 8; b = b[8:] {
					w := int(b[4]) | int(b[5])<<8
					k.Group = append(k.Group, NHMember{ID: binary.NativeEndian.Uint32(b), Weight: w + 1})
				}
			case nhaHWStatsEnable:
				k.HWStats = nativeU32(v) != 0
			case nhaHWStatsUsed:
				k.HWUsed = nativeU32(v) != 0
			case nhaResGroup:
				sub, _ := nl.ParseRouteAttr(v)
				for _, s := range sub {
					switch s.Attr.Type {
					case nhaResBuckets:
						k.Buckets = int(nativeU16(s.Value))
					case nhaResIdleTimer:
						k.Idle = nativeU32(s.Value)
					case nhaResUnbalTimer:
						k.Unbalanced = nativeU32(s.Value)
					case nhaResUnbalTime:
						if len(s.Value) >= 8 {
							k.UnbalancedTime = binary.NativeEndian.Uint64(s.Value)
						}
					}
				}
			case nhaGroupStats:
				k.Packets = map[uint32]uint64{}
				entries, _ := nl.ParseRouteAttr(v)
				for _, e := range entries {
					if e.Attr.Type&nl.NLA_TYPE_MASK != nhaGroupStatEntry {
						continue
					}
					fields, _ := nl.ParseRouteAttr(e.Value)
					var id uint32
					var pkts uint64
					for _, f := range fields {
						switch f.Attr.Type {
						case nhaGroupStatID:
							id = nativeU32(f.Value)
						case nhaGroupStatPkts:
							// The kernel's uint: four bytes or eight.
							if len(f.Value) >= 8 {
								pkts = binary.NativeEndian.Uint64(f.Value)
							} else {
								pkts = uint64(nativeU32(f.Value))
							}
						}
					}
					k.Packets[id] = pkts
				}
			}
		}
		if k.ID != 0 {
			out[k.ID] = k
		}
	}
	return out, nil
}

// dumpFallback says what a failed dump means: EINVAL to one with the statistics flag is
// a kernel that doesn't know the flag, which is asked again without it; EOPNOTSUPP, or EINVAL to
// one without, is a kernel with no nexthop objects, which has none. Anything else is an error.
func dumpFallback(err error, stats bool) string {
	switch {
	case errors.Is(err, unix.EINVAL) && stats:
		return "without-stats"
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.EINVAL):
		return "none"
	}
	return ""
}

// Actual implements recon.Subsystem. It reports every nexthop, and which are on record as ours.
func (s *Nexthops) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	k, err := dumpNexthops(links, true) // with the statistics flag, as only then does the kernel say whether hardware counting is on
	if err != nil {
		return nil, err
	}
	addrs, err := readAddrs(links)
	if err != nil {
		return nil, fmt.Errorf("reading addresses: %w", err)
	}
	return s.actualFrom(links, k, addrs), nil
}

// actualFrom is Actual from a read already made.
func (s *Nexthops) actualFrom(links map[string]LinkInfo, k map[uint32]KernelNexthop, addrs map[string]AddrInfo) *NexthopsActual {
	a := &NexthopsActual{Kernel: k, Owned: map[uint32]string{}, Up: map[string]bool{}, Carrier: map[string]bool{}, Link: kernelLinkProbe()}
	for n, l := range links {
		a.Up[n], a.Carrier[n] = l.Up, l.Carrier
	}
	a.Connected = connectedFromAddrs(addrs)
	s.k.read(func(st *record) {
		for id, row := range st.Nexthops {
			a.Owned[id] = row
		}
		a.Names = maps.Clone(st.NexthopNames)
	})
	return a
}

// Apply implements recon.Subsystem.
func (s *Nexthops) Apply(ctx context.Context, ops []recon.Op) error {
	// One the kernel refuses is that nexthop's own failure: the rest still go in, and every refusal is
	// reported, so a refused nexthop doesn't keep the others out.
	var errs []error
	for _, op := range ops {
		a, ok := op.Data.(nexthopAction)
		if !ok {
			return fmt.Errorf("%s: not a nexthop op", op.Object)
		}
		if err := s.applyOne(ctx, a); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", op.Object, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Nexthops) applyOne(ctx context.Context, a nexthopAction) error {
	switch a.Do {
	case "ensure":
		got, err := s.Actual(ctx)
		if err != nil {
			return err
		}
		// What the kernel has now, with nothing to compare against: as a fresh plan would do.
		var errs []error
		for _, op := range s.Plan(a.Ensure, got) {
			if err := s.applyOne(ctx, op.Data.(nexthopAction)); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", op.Object, err))
			}
		}
		return errors.Join(errs...)
	case "conflict":
		return fmt.Errorf("the kernel has a nexthop with id %d that isn't this row's: give this row another nexthop-id, or remove the row that has this one", a.NH.ID)
	case "write":
		return s.write(a, unix.NLM_F_CREATE|unix.NLM_F_REPLACE)
	case "remake":
		if err := deleteNexthop(a.NH.ID); err != nil {
			return err
		}
		return s.write(a, unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	case "remove":
		if err := deleteNexthop(a.ID); err != nil {
			return err
		}
		return s.k.update(func(st *record) { delete(st.Nexthops, a.ID); delete(st.NexthopNames, a.ID) })
	case "forget":
		return s.k.update(func(st *record) { delete(st.Nexthops, a.ID); delete(st.NexthopNames, a.ID) })
	case "handover":
		// The kernel's object is already as the new row wants it: only the record moves (A-5750).
		return s.k.update(func(st *record) { st.Nexthops[a.NH.ID], st.NexthopNames[a.NH.ID] = a.NH.RowID, a.NH.Name })
	}
	return fmt.Errorf("unknown action %s", a.Do)
}

// write puts one nexthop in the kernel, on record first, so a crash in between leaves a record of
// something not there, which the next plan puts right, rather than one nobody owns.
func (s *Nexthops) write(a nexthopAction, flags int) error {
	n := a.NH
	if err := s.k.update(func(st *record) { st.Nexthops[n.ID], st.NexthopNames[n.ID] = n.RowID, n.Name }); err != nil {
		return err
	}
	links, err := readLinks()
	if err != nil {
		return err
	}
	fam := uint8(unix.AF_UNSPEC)
	var nhFlags uint32
	if !n.isGroup() {
		fam = unix.AF_INET
		if n.Family == 6 {
			fam = unix.AF_INET6
		}
		if n.Onlink {
			nhFlags |= unix.RTNH_F_ONLINK
		}
	}
	req := nl.NewNetlinkRequest(rtmNewNexthop, flags|unix.NLM_F_ACK)
	req.AddData(nhHeader(fam, 0, n.Proto, nhFlags))
	req.AddData(nl.NewRtAttr(nhaID, u32(int64(n.ID))))
	switch {
	case n.isGroup():
		buf := make([]byte, 0, 8*len(a.Members))
		for _, m := range a.Members {
			e := make([]byte, 8)
			binary.NativeEndian.PutUint32(e, m.ID)
			w := m.Weight - 1
			e[4], e[5] = byte(w), byte(w>>8) // weight, and weight_high since 6.12
			buf = append(buf, e...)
		}
		req.AddData(nl.NewRtAttr(nhaGroup, buf))
		typ := int64(nhGroupMpath)
		if n.Resilient {
			typ = nhGroupResilient
		}
		req.AddData(nl.NewRtAttr(nhaGroupType, u16(typ)))
		if n.Resilient {
			res := nl.NewRtAttr(nhaResGroup|unix.NLA_F_NESTED, nil)
			res.AddRtAttr(nhaResBuckets, u16(int64(n.Buckets)))
			res.AddRtAttr(nhaResIdleTimer, u32(int64(n.Idle)))
			res.AddRtAttr(nhaResUnbalTimer, u32(int64(n.Unbalanced)))
			req.AddData(res)
		}
		if n.HWStats {
			req.AddData(nl.NewRtAttr(nhaHWStatsEnable, u32(1)))
		} else {
			req.AddData(nl.NewRtAttr(nhaHWStatsEnable, u32(0)))
		}
		if n.FDB {
			req.AddData(nl.NewRtAttr(nhaFDB, nil))
		}
	case n.Blackhole:
		req.AddData(nl.NewRtAttr(nhaBlackhole, nil))
	default:
		if n.Gateway.IsValid() {
			req.AddData(nl.NewRtAttr(nhaGateway, addrBytes(n.Gateway)))
		}
		if n.Dev != "" {
			l, ok := links[n.Dev]
			if !ok {
				return fmt.Errorf("no interface %s", n.Dev)
			}
			req.AddData(nl.NewRtAttr(nhaOIF, u32(int64(l.Index))))
		}
		if n.FDB {
			req.AddData(nl.NewRtAttr(nhaFDB, nil))
		}
	}
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		return fmt.Errorf("writing nexthop %d: %w", n.ID, err)
	}
	return nil
}

func deleteNexthop(id uint32) error {
	req := nl.NewNetlinkRequest(rtmDelNexthop, unix.NLM_F_ACK)
	req.AddData(nhHeader(unix.AF_UNSPEC, 0, 0, 0))
	req.AddData(nl.NewRtAttr(nhaID, u32(int64(id))))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("deleting nexthop %d: %w", id, err)
	}
	return nil
}

// StatusPaths implements recon.StatusSource.
func (s *Nexthops) StatusPaths() []string { return []string{routing.Nexthop.Path} }

// nexthopRead is what a nexthop row's status shares with the other rows of a listing: the kernel's links,
// nexthops and addresses read once, the box's own numbering, and the verify of the whole set, which a row asks
// for only if it needs it.
type nexthopRead struct {
	e      *schema.Effective
	links  map[string]LinkInfo
	all    map[uint32]KernelNexthop
	addrs  map[string]AddrInfo
	ids    map[string]uint32
	names  map[uint32]string
	s      *Nexthops
	once   sync.Once
	actual *NexthopsActual
	drift  []recon.Drift
	derr   error
}

func (s *Nexthops) readForStatus(e *schema.Effective) (*nexthopRead, error) {
	statusReads.nexthops.Add(1)
	links, err := statusKernel.links()
	if err != nil {
		return nil, err
	}
	all, err := statusKernel.nexthops(links, true)
	if err != nil {
		return nil, err
	}
	addrs, err := statusKernel.addrs(links)
	if err != nil {
		return nil, err
	}
	ids := nexthopIDs(e)
	names := map[uint32]string{}
	for _, o := range e.Rows(routing.Nexthop.Path) {
		names[ids[o.ID]] = o.Get("name").Str()
	}
	return &nexthopRead{e: e, links: links, all: all, addrs: addrs, ids: ids, names: names, s: s}, nil
}

// verified is the verify of the whole desired set against what was read, once.
func (n *nexthopRead) verified() (*NexthopsActual, []recon.Drift, error) {
	n.once.Do(func() {
		n.actual = n.s.actualFrom(n.links, n.all, n.addrs)
		var d recon.State
		if d, n.derr = n.s.Desired(n.e); n.derr == nil {
			n.drift = verifyNexthops(d.(*NexthopsDesired), n.actual)
		}
	})
	return n.actual, n.drift, n.derr
}

// Status implements recon.StatusSource. Everything is the kernel's, read now.
func (s *Nexthops) Status(ctx context.Context, r schema.EffRow) (map[string]any, error) {
	n, err := s.readForStatus(r.Effective())
	if err != nil {
		return nil, err
	}
	return n.rowStatus(r), nil
}

// StatusRows implements recon.ListStatusSource: the kernel is read once for the listing, not once a row.
func (s *Nexthops) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	out := make([]recon.RowStatus, len(rows))
	if len(rows) == 0 {
		return out
	}
	n, err := s.readForStatus(rows[0].Effective())
	for i, r := range rows {
		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].Status = n.rowStatus(r)
	}
	return out
}

func (n *nexthopRead) rowStatus(r schema.EffRow) map[string]any {
	links, all, addrs, e, ids, names := n.links, n.all, n.addrs, n.e, n.ids, n.names
	gw, _ := netip.ParseAddr(r.Get("gateway").Str())
	id := ids[r.ID]
	out := map[string]any{"id": id, "installed": false, "inactive-reason": "", "kind": "", "kernel-scope": "", "kernel-protocol": 0,
		"flags": []string{}, "members": []string{}, "member-packets": []string{}, "resilient-buckets": 0, "resilient-idle-timer": "",
		"resilient-unbalanced-timer": "", "unbalanced-time": "", "hw-stats-used": false, "used-by": nexthopUsers(e, r.ID)}
	k, there := all[id]
	if !there {
		switch {
		case !r.Enabled():
			out["inactive-reason"] = "disabled"
		case r.Get("interface").Str() != "":
			l, ok := links[r.Get("interface").Str()]
			switch {
			case !ok:
				out["inactive-reason"] = "interface-missing"
			case !l.Up:
				out["inactive-reason"] = "interface-down"
			case !l.Carrier:
				out["inactive-reason"] = "no-carrier"
			case !gatewayReachable(&NexthopSpec{Dev: r.Get("interface").Str(), Gateway: gw, Onlink: r.Get("onlink").Bool(), Blackhole: r.Get("blackhole").Bool(), FDB: r.Get("fdb").Bool()}, connectedFromAddrs(addrs), nil, nil):
				out["inactive-reason"] = "gateway-unreachable"
			default:
				out["inactive-reason"] = "apply-error"
			}
		case len(r.Get("group").Items()) > 0:
			out["inactive-reason"] = "member-missing"
		default:
			out["inactive-reason"] = "apply-error"
		}
		return out
	}
	// The read and the verify are shared by the rows of a listing.
	if a, drift, derr := n.verified(); a.Owned[id] == r.ID {
		if derr == nil {
			for _, dr := range drift {
				if dr.Object == "nexthop "+r.Get("name").Str()+" ("+strconv.FormatUint(uint64(id), 10)+")" && dr.Field != "present" {
					out["inactive-reason"] = "differs: " + dr.Field
				}
			}
		}
		out["installed"] = out["inactive-reason"] == ""
	} else {
		out["inactive-reason"] = "another writer has this id"
	}
	switch {
	case len(k.Group) > 0:
		out["kind"] = "group"
	case k.FDB:
		out["kind"] = "fdb"
	case k.Blackhole:
		out["kind"] = "blackhole"
	case k.Gateway.IsValid():
		out["kind"] = "gateway"
	default:
		out["kind"] = "interface"
	}
	out["kernel-scope"] = kernelScopeWord(int(k.Scope))
	out["kernel-protocol"] = int(k.Proto)
	var flags []string
	for _, f := range []struct {
		bit  uint32
		word string
	}{{rtnhFDead, "dead"}, {rtnhFLinkdown, "linkdown"}, {unix.RTNH_F_ONLINK, "onlink"}, {rtnhFOffload, "offload"}, {rtnhFTrap, "trap"}} {
		if k.Flags&f.bit != 0 {
			flags = append(flags, f.word)
		}
	}
	if flags != nil {
		out["flags"] = flags
	}
	var members, packets []string
	for _, m := range k.Group {
		members = append(members, fmt.Sprintf("%s (%d) weight %d", orWord(names[m.ID], "?"), m.ID, m.Weight))
		packets = append(packets, fmt.Sprintf("%s (%d) %d", orWord(names[m.ID], "?"), m.ID, k.Packets[m.ID]))
	}
	if members != nil {
		out["members"], out["member-packets"] = members, packets
	}
	if k.GroupType == nhGroupResilient {
		out["resilient-buckets"] = k.Buckets
		out["resilient-idle-timer"] = schema.FormatDuration(time.Duration(k.Idle) * time.Second / clockTicks)
		out["resilient-unbalanced-timer"] = schema.FormatDuration(time.Duration(k.Unbalanced) * time.Second / clockTicks)
		out["unbalanced-time"] = schema.FormatDuration(time.Duration(k.UnbalancedTime) * time.Second / clockTicks)
	}
	out["hw-stats-used"] = k.HWUsed
	return out
}

// nexthopUsers names the routes and groups that name a nexthop row.
func nexthopUsers(e *schema.Effective, id string) []string {
	out := []string{}
	for _, r := range ipfam.EffRoutes(e) {
		if r.Get("nexthop-group").Str() == id {
			out = append(out, "route "+r.Get("dst-address").Str())
		}
	}
	for _, r := range e.Rows(routing.Nexthop.Path) {
		for _, m := range r.Get("group").Items() {
			if m.Str() == id {
				out = append(out, "group "+r.Get("name").Str())
			}
		}
	}
	return out
}

// kernelLinkProbe asks the kernel, as a nexthop object's gateway check does: a route get of the gateway with the
// interface as its output must answer with a unicast route that has no gateway of its own (a route through another
// router is not on link, and a local address is no gateway). The lookup is the FIB's own (fibmatch): a plain route get
// with an output interface answers for any address when no route is there, assuming it is on the link (lab, 2026-11-22),
// where the FIB match is refused with "host unreachable", which is what the kernel's own check sees.
func kernelLinkProbe() *LinkProbe {
	return &LinkProbe{Ask: func(dev string, gw netip.Addr) bool {
		l, err := netlink.LinkByName(dev)
		if err != nil {
			return false
		}
		rs, err := netlink.RouteGetWithOptions(net.IP(gw.AsSlice()), &netlink.RouteGetOptions{OifIndex: l.Attrs().Index, FIBMatch: true})
		if err != nil || len(rs) == 0 {
			return false
		}
		r := rs[0]
		return r.Type == unix.RTN_UNICAST && r.LinkIndex == l.Attrs().Index && len(r.Gw) == 0 && len(r.MultiPath) == 0
	}}
}
