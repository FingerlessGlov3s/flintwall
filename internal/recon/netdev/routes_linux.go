//go:build linux

package netdev

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/state"
)

func typeWord(t int) string {
	switch t {
	case unix.RTN_UNICAST:
		return "unicast"
	case unix.RTN_BLACKHOLE:
		return "blackhole"
	case unix.RTN_UNREACHABLE:
		return "unreachable"
	case unix.RTN_PROHIBIT:
		return "prohibit"
	case unix.RTN_LOCAL:
		return "local"
	case unix.RTN_BROADCAST:
		return "broadcast"
	case unix.RTN_MULTICAST:
		return "multicast"
	case unix.RTN_ANYCAST:
		return "anycast"
	case unix.RTN_THROW:
		return "throw"
	}
	return strconv.Itoa(t)
}

func typeNumber(w string) int {
	switch w {
	case "blackhole":
		return unix.RTN_BLACKHOLE
	case "unreachable":
		return unix.RTN_UNREACHABLE
	case "prohibit":
		return unix.RTN_PROHIBIT
	}
	return unix.RTN_UNICAST
}

func ipOf(b net.IP) netip.Addr {
	if b == nil {
		return netip.Addr{}
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}
	}
	return a.Unmap()
}

func prefixOf(n *net.IPNet, fam int) netip.Prefix {
	if n == nil {
		if fam == netlink.FAMILY_V6 {
			return netip.MustParsePrefix("::/0")
		}
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	a := ipOf(n.IP)
	bits, _ := n.Mask.Size()
	if fam == netlink.FAMILY_V6 {
		a = netip.AddrFrom16(a.As16()).WithZone("")
	}
	return netip.PrefixFrom(a, bits)
}

// listRoutes reads every route the kernel has, in every table but local, which it writes itself.
// A dump that ran into a change is read again: half a table would look like drift.
func listRoutes(links map[string]LinkInfo) ([]KernelRoute, error) {
	return listRoutesWhere(links, nil)
}

// listRoutesWhere is listRoutes for the routes keep accepts, by raw message (nil takes all).
func listRoutesWhere(links map[string]LinkInfo, keep func(m []byte) bool) ([]KernelRoute, error) {
	return listRoutesFams(links, keep, []int{4, 6}, nil)
}

// appendKeyed adds the routes of a dump that aren't in the local table, each with its key.
func appendKeyed(out, list []KernelRoute) []KernelRoute {
	for _, kr := range list {
		if kr.Table == tableLocal {
			continue
		}
		kr.Key = routeKeyFull(kr.Table, kr.Dst, kr.Metric, kr.Tos, kr.Src)
		out = append(out, kr)
	}
	return out
}

// world reads what decides whether a route can be installed.
func (k *Kernel) world(links map[string]LinkInfo, routes []KernelRoute) (*RouteWorld, error) {
	w := &RouteWorld{Links: map[string]bool{}, Local: map[netip.Addr]bool{}, Checks: k.checks.states(), CheckProves: k.checks.proving()}
	if k.HARole != nil {
		w.HARole = k.HARole()
	}
	for n, l := range links {
		w.Links[n] = l.Up
	}
	for i := range routes {
		r := &routes[i]
		if r.Proto == protoKernel && r.Table == tableMain && r.Type == "unicast" && len(r.Hops) == 1 && !r.Hops[0].Gw.IsValid() {
			w.Connected = append(w.Connected, Connected{Prefix: r.Dst, Iface: r.Hops[0].Dev})
		}
	}
	addrs, err := readAddrs(links)
	if err != nil {
		return nil, fmt.Errorf("reading addresses: %w", err)
	}
	for _, a := range addrs {
		// A tentative IPv6 address isn't usable yet, and the kernel refuses it as a source. The
		// route waits for it, and the event when it's done brings the route in.
		if a.Flags&(ifaTentative|ifaDadFailed) != 0 {
			continue
		}
		if p, err := netip.ParsePrefix(a.Addr); err == nil {
			w.Local[p.Addr()] = true
		}
	}
	nhs, err := dumpNexthops(links, false)
	if err != nil {
		return nil, err
	}
	w.Nexthops = map[uint32]bool{}
	for id := range nhs {
		w.Nexthops[id] = true
	}
	return w, nil
}

// indexRoutes keys a dump's routes, the first of two with one key standing.
func indexRoutes(list []KernelRoute) map[string]KernelRoute {
	m, _ := indexRoutesDups(list)
	return m
}

// indexRoutesDups is indexRoutes, and the routes it left out for a key already held (N4).
func indexRoutesDups(list []KernelRoute) (map[string]KernelRoute, []KernelRoute) {
	m := map[string]KernelRoute{}
	var dups []KernelRoute
	for _, r := range list {
		if _, dup := m[r.Key]; !dup {
			m[r.Key] = r
		} else {
			dups = append(dups, r)
		}
	}
	return m, dups
}

// Actual implements recon.Subsystem. In a reconcile pass it reads only the routes the pass needs
// (A-1360, leanKeep); anywhere else, and whenever leanKeep is in doubt, the whole table.
func (s *Routes) Actual(ctx context.Context) (recon.State, error) {
	return s.actualWithin(ctx, false)
}

// actualWithin is Actual, for the route view with limited set: its read of the table then has a budget
// (routeViewReadLimit), and when the table changes through all of it the error says so
// (ROUTE-READ-CHURN-1, A-2838).
func (s *Routes) actualWithin(ctx context.Context, limited bool) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	keep := s.leanKeep(ctx)
	var list []KernelRoute
	if limited {
		list, err = s.k.readLimited(routeViewReadLimit, func(b *readBudget) ([]KernelRoute, error) {
			return listRoutesFams(links, keep, []int{4, 6}, b)
		})
	} else {
		list, err = listRoutesWhere(links, keep)
	}
	if err != nil {
		return nil, err
	}
	if keep != nil {
		s.k.routeEv.leanReads.Add(1)
	} else {
		s.k.routeEv.fullReads.Add(1)
	}
	a, err := s.actualFromList(links, list, keep != nil)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// actualFromList is Actual from the routes already read. lean says the read left out routes nothing
// needs.
func (s *Routes) actualFromList(links map[string]LinkInfo, list []KernelRoute, lean bool) (*RoutesActual, error) {
	w, err := s.k.world(links, list)
	if err != nil {
		return nil, err
	}
	routes, dups := indexRoutesDups(list)
	a := &RoutesActual{Routes: routes, Dups: dups, World: w, Owned: map[string]bool{}, Names: s.k.namesOnDisk(), Lean: lean}
	keys := make([]string, 0, len(list))
	for _, r := range list {
		keys = append(keys, r.Key)
		if r.Metric == terminalMetric {
			s.k.routeMu.Lock()
			s.k.terminalSeen[r.Key] = true
			s.k.routeMu.Unlock()
		}
	}
	s.k.sawRoutes(keys...)
	a.Seen = s.k.seenRoutes()
	a.LinkFlushed = s.k.linkFlushedFor(routes)
	s.k.read(func(st *record) {
		for k := range st.Routes {
			a.Owned[k] = true
		}
	})
	if devs, err := s.k.readWG(links); err == nil {
		for n, d := range devs {
			if d.FwMark != 0 {
				continue // a mark keeps its outer packets out of the tunnel, by a rule
			}
			for _, p := range d.Peers {
				if ap, err := netip.ParseAddrPort(p.Endpoint); err == nil {
					a.Endpoints = append(a.Endpoints, PeerEndpoint{Tunnel: n, Addr: ap.Addr().Unmap()})
				}
			}
		}
		sort.Slice(a.Endpoints, func(i, j int) bool { return a.Endpoints[i].Addr.Less(a.Endpoints[j].Addr) })
	}
	return a, nil
}

// refreshDefaults reads the default routes other writers put in main: what a router advertisement,
// a DHCP client or BIRD learned (learnedDefault), which an interface's managed table has to follow. An interface that
// learned one stays a WAN when it goes, as that's a dead WAN, which is when its table has to hold
// with its blackhole, or replies still marked for it would leave by another. It stops being one
// when it couldn't learn another: its link is here, and accept_ra is off; or its link is gone and
// no row of the config names it, as after a row was removed or the interface renamed. A failed read changes
// nothing, as an empty answer would un-pin every such interface at once.
//
// A read stands while nothing that could change it has happened (A-1658): no route event the filter
// let through (a default's always is), no link or address event and no routes apply since, for up to
// defaultsMaxAge. Every caller of the engine's Running, such as the backup schedule each second, comes
// here, and on a full table each read is a dump of every route. One read runs at a time, and callers
// that waited for it take what it read: while BIRD loads a table an IPv6 dump can take seconds.
func (k *Kernel) refreshDefaults(named func(string) bool) dynamicDefaults {
	if k.noLiveDefaults {
		return nil
	}
	fresh := func() (dynamicDefaults, uint64, bool) {
		seq := k.routeEv.seq.Load()
		k.routeMu.Lock()
		defer k.routeMu.Unlock()
		if !k.defaultsAt.IsZero() && k.defaultsSeq == seq && time.Since(k.defaultsAt) < defaultsMaxAge {
			return k.defaults, seq, true
		}
		return nil, seq, false
	}
	if d, _, ok := fresh(); ok {
		return d
	}
	k.defaultsRead.Lock()
	defer k.defaultsRead.Unlock()
	d, seq, ok := fresh()
	if ok {
		return d
	}
	k.defaultsDumps.Add(1)
	links, err := readLinks()
	var list []KernelRoute
	if err == nil {
		// Only a default route can be a learned one, so the rest of a full table isn't parsed.
		list, err = listRoutesWhere(links, defaultRouteMsg)
	}
	if err != nil {
		k.routeMu.Lock()
		defer k.routeMu.Unlock()
		return k.defaults
	}
	out := dynamicDefaults{}
	for i := range list {
		r := &list[i]
		if !learnedDefault(r) {
			continue
		}
		if out[r.Hops[0].Dev] == nil {
			out[r.Hops[0].Dev] = map[int]netip.Addr{}
		}
		out[r.Hops[0].Dev][familyInt(r.Dst.Addr())] = r.Hops[0].Gw
	}
	changed := false
	k.read(func(st *record) {
		for n := range out {
			if !st.LearnedWANs[n] {
				changed = true
			}
		}
		for n := range st.LearnedWANs {
			if _, now := out[n]; now {
				continue
			}
			_, here := links[n]
			ra := ""
			if here {
				ra, _ = readSysctl("ipv6/conf/" + n + "/accept_ra")
			}
			if !learnedStays(here, ra, named != nil && named(n)) {
				changed = true
				continue
			}
			out[n] = map[int]netip.Addr{} // a WAN with nothing to route by: only its blackhole
		}
	})
	if changed {
		_ = k.update(func(st *record) {
			st.LearnedWANs = map[string]bool{}
			for n := range out {
				st.LearnedWANs[n] = true
			}
		})
	}
	k.routeMu.Lock()
	k.defaults = out
	// Its age runs from when it was taken; whether anything moved, from when it started.
	k.defaultsAt, k.defaultsSeq = time.Now(), seq
	if changed {
		k.defaultsAt = time.Time{} // the record moved: the next caller reads again
	}
	k.routeMu.Unlock()
	return out
}

// acceptRAWritten is told that accept_ra was written on an interface, and moves the route event
// sequence, so the next read of the learned defaults is taken afresh: whether an interface on record
// can still learn a default is read from accept_ra. The commit that wrote it planned with a read from
// before the write, and the watcher's pass after the commit must not be given that one again, or a
// WAN that can no longer learn a default keeps its table until the next periodic pass (A-1696).
func (k *Kernel) acceptRAWritten(string) { k.routeEv.seq.Add(1) }

// defaultsMaxAge bounds how long a read of the learned defaults stands with nothing seen to change
// it, for what no event says, such as accept_ra turned off by hand. A commit's write of it is said
// (acceptRAWritten).
const defaultsMaxAge = 5 * time.Second

func netOf(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func netipToIP(a netip.Addr) net.IP {
	if !a.IsValid() {
		return nil
	}
	return net.IP(a.AsSlice())
}

// deleteKernelRoute removes a route by its key. A route that's already gone is what was asked for.
func deleteKernelRoute(key string, a *RoutesActual) error {
	got, ok := a.Routes[key]
	if !ok {
		return nil
	}
	// Someone has since written their own route here. It's theirs, and shows as foreign once this
	// key is off the record. The boot's management defaults (243) are Flintwall's, and come here only when
	// management-from=config takes them away (A-5133).
	if got.Proto != protoStatic && got.Proto != protoManaged && got.Proto != protoPPP && got.Proto != protoBootMgmt {
		return nil
	}
	err := removeRoute(got)
	if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// Apply implements recon.Subsystem. It looks at the kernel as it is by now, with this commit's
// addresses on, so a route the plan expected to be able to install but can't yet just waits, and
// Verify reports it. A failure on one route doesn't stop the others.
func (s *Routes) Apply(ctx context.Context, ops []recon.Op) (result error) {
	// What a Verify read before this is no longer the kernel's (A-990).
	defer s.k.routeEv.seq.Add(1)
	// Routes taken off the record are written once, here, not once each.
	defer func() {
		if err := s.k.flush(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	got, err := s.Actual(ctx)
	if err != nil {
		return err
	}
	a := got.(*RoutesActual)
	links, err := readLinks()
	if err != nil {
		return err
	}
	var d *RoutesDesired
	var rs *resolver
	var errs []error
	// Flushes asked for by withdrawals start once every op here is done, so the routes the flows move
	// to are in, and the commit doesn't wait for them (A-1215).
	flushes := map[string]flushJob{}
	var order []string
	defer func() {
		for _, key := range order {
			s.k.flushQ.ask(key, flushes[key])
		}
	}()
	ask := func(key string, job flushJob) {
		if j, ok := flushes[key]; ok {
			j.join(job)
			flushes[key] = j
			return
		}
		flushes[key] = job
		order = append(order, key)
	}
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		x, ok := op.Data.(routeAction)
		if !ok {
			return fmt.Errorf("%s: not a route op", op.Object)
		}
		if x.D != nil && d != x.D {
			d = x.D
			rs = newResolver(d, a.World)
		}
		if err := s.applyOne(ctx, x, a, rs, links, ask); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", op.Object, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Routes) applyOne(ctx context.Context, x routeAction, a *RoutesActual, rs *resolver, links map[string]LinkInfo, flush func(key string, job flushJob)) error {
	key := x.Key
	switch x.Do {
	case "conflict":
		return errors.New("the kernel has a route with this destination and metric that isn't Flintwall's")
	case "forget":
		s.k.forgetRoute(key)
		return nil
	case "adopt":
		return s.k.ownRoute(key)
	case "linkflush":
		// The route stays as it is (the kernel marked it, or took it with the link): only its flows end, once
		// for this loss, until the route is usable again (A-5584).
		var only []addrRange
		if !x.FlushAll {
			only = x.D.SNATTo
		}
		job := flushJobFor(x.Flush, x.FlushFamily, x.D.NATKeep, only, !x.FlushAll, links)
		job.Sels = x.Sels
		flush(key, job)
		s.k.markLinkFlushed(key, true)
		return nil
	case "withdraw", "remove":
		if err := deleteKernelRoute(key, a); err != nil {
			return err
		}
		// A route that's only withdrawn is off the record too: when it comes back it's made again.
		s.k.forgetRoute(key)
		if len(x.Flush) > 0 {
			var only []addrRange
			if !x.FlushAll {
				only = x.D.SNATTo
			}
			// Asked for here, run after the commit: what it does, or fails to, is in the route's status
			// and its alarm, not this commit's result (A-1215).
			job := flushJobFor(x.Flush, x.FlushFamily, x.D.NATKeep, only, !x.FlushAll, links)
			job.Sels = x.Sels
			flush(key, job)
		} else if len(x.Sels) > 0 {
			flush(key, flushJob{Sels: x.Sels})
		}
		return nil
	case "names":
		s.k.writeNames(tablesFile(x.D))
		return nil
	case "sweep":
		// The full apply's own removal pass: whatever's on record that nothing wants now.
		wanted := map[string]bool{}
		for i := range x.D.Routes {
			wanted[x.D.Routes[i].Key] = true
		}
		for k := range a.Owned {
			if wanted[k] {
				continue
			}
			if err := deleteKernelRoute(k, a); err != nil {
				return err
			}
			s.k.forgetRoute(k)
		}
		// The boot's management defaults, once the config keeps the port (A-5133).
		if x.D.DropBoot {
			for k, r := range a.Routes {
				if r.Proto == protoBootMgmt && !wanted[k] && !a.Owned[k] {
					if err := deleteKernelRoute(k, a); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	spec := rs.route(key)
	if spec == nil {
		return errors.New("not in what's wanted")
	}
	res := rs.resolve(spec)
	if res.Reason != "" {
		if x.Do == "ensure" && a.Owned[key] {
			return deleteKernelRoute(key, a)
		}
		return nil // it waits, and Verify says for what
	}
	if x.Lost && spec.Metric == terminalMetric {
		// Only one this daemon has seen. After a power cut the kernel starts empty, which is no one's
		// loss of anything, and every terminal would otherwise alarm at every boot.
		s.k.routeMu.Lock()
		if s.k.terminalSeen[key] {
			s.k.terminalLost[key] = s.k.now()
		}
		s.k.routeMu.Unlock()
	}
	if x.Do == "ensure" {
		if cur, there := a.Routes[key]; there && len(sameRoute(spec, &res, &cur)) == 0 {
			return s.k.ownRoute(key)
		}
		if _, there := a.Routes[key]; there && spec.Kind == kindBoot {
			return nil // the boot's, as it wrote it (A-5133)
		}
		if cur, there := a.Routes[key]; there && !a.Owned[key] && ownedProto(cur.Proto) && cur.Proto != spec.Proto {
			return errors.New("the kernel has a route with this destination and metric that isn't Flintwall's")
		}
	}
	// On record first, so a crash leaves a record of something that isn't there, which the next
	// plan puts right. The other way round would leave a route nobody remembers.
	if err := s.k.ownRoute(key); err != nil {
		return err
	}
	if err := writeRoute(spec, &res, links); err != nil {
		return err
	}
	s.k.sawRoutes(key)
	if len(x.Sels) > 0 {
		// A default back: the flows on other ways out that would now leave by it end, after the
		// commit, as a withdrawal's do (A-1751).
		flush(key, flushJob{Sels: x.Sels})
	}
	return nil
}

func (k *Kernel) namesPath() string {
	return filepath.Join(k.iprouteDir, "rt_tables.d", "flintwall.conf")
}

func (k *Kernel) namesOnDisk() string {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	if k.namesWritten != "" {
		return k.namesWritten
	}
	b, err := os.ReadFile(k.namesPath())
	if err != nil {
		return ""
	}
	k.namesWritten = string(b)
	return k.namesWritten
}

// protosFile lets ip route print a name for each protocol Flintwall writes.
const protosFile = "# Written by flintwalld.\n240\tflintwall\n241\tflintwall-addon\n242\tflintwall-managed\n243\tflintwall-boot\n"

// writeNames is for people reading ip route, and nothing depends on it, so a failure is a note in
// the log rather than a failed commit. It isn't tried again until what it would write changes.
func (k *Kernel) writeNames(content string) {
	k.routeMu.Lock()
	k.namesWritten = content
	k.routeMu.Unlock()
	write := func(path, text string) error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		tmp := path + ".new"
		if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}
	err := write(k.namesPath(), content)
	if err == nil {
		err = write(filepath.Join(k.iprouteDir, "rt_protos.d", "flintwall.conf"), protosFile)
	}
	if err != nil {
		k.refreshMu.Lock()
		k.notes = append(k.notes, "table names not written, so ip route prints numbers: "+err.Error())
		k.refreshMu.Unlock()
	}
}

// Rules.

func ruleFromAttrs(fam int, m []byte) (RuleInfo, error) {
	var out RuleInfo
	if len(m) < 12 {
		return out, errors.New("short rule message")
	}
	// struct fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, then a u32 of flags.
	dstLen, srcLen := int(m[1]), int(m[2])
	out.Family, out.TOS, out.Table, out.Action = 4, int(m[3]), uint32(m[4]), int(m[7])
	if fam == netlink.FAMILY_V6 {
		out.Family = 6
	}
	out.Suppress = -1
	flags := binary.NativeEndian.Uint32(m[8:12])
	out.Detached = flags&(unix.FIB_RULE_IIF_DETACHED|unix.FIB_RULE_OIF_DETACHED) != 0
	out.Invert = flags&unix.FIB_RULE_INVERT != 0
	attrs, err := nl.ParseRouteAttr(m[12:])
	if err != nil {
		return out, err
	}
	var mask uint32
	hasMask := false
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type {
		case nl.FRA_TABLE:
			out.Table = binary.NativeEndian.Uint32(v)
		case nl.FRA_PRIORITY:
			out.Pref = int(binary.NativeEndian.Uint32(v))
		case nl.FRA_SRC:
			if ad, ok := netip.AddrFromSlice(v); ok {
				out.Src = netip.PrefixFrom(ad, srcLen)
			}
		case nl.FRA_DST:
			if ad, ok := netip.AddrFromSlice(v); ok {
				out.Dst = netip.PrefixFrom(ad, dstLen)
			}
		case nl.FRA_IIFNAME:
			out.IIF = ifName(v)
		case nl.FRA_OIFNAME:
			out.OIF = ifName(v)
		case nl.FRA_FWMARK:
			out.Mark, out.HasMark = binary.NativeEndian.Uint32(v), true
		case nl.FRA_FWMASK:
			mask, hasMask = binary.NativeEndian.Uint32(v), true
		case nl.FRA_SUPPRESS_PREFIXLEN:
			if s := binary.NativeEndian.Uint32(v); s != 0xffffffff {
				out.Suppress = int(s)
			}
		case nl.FRA_IP_PROTO:
			out.IPProto = int(v[0])
		case nl.FRA_PROTOCOL:
			out.Proto = v[0]
		case nl.FRA_DPORT_RANGE:
			out.DPort = canonRange(fmt.Sprintf("%d-%d", binary.NativeEndian.Uint16(v[0:2]), binary.NativeEndian.Uint16(v[2:4])))
		case nl.FRA_SPORT_RANGE:
			out.SPort = canonRange(fmt.Sprintf("%d-%d", binary.NativeEndian.Uint16(v[0:2]), binary.NativeEndian.Uint16(v[2:4])))
		case nl.FRA_UID_RANGE:
			out.UID = fmt.Sprintf("%d-%d", binary.NativeEndian.Uint32(v[0:4]), binary.NativeEndian.Uint32(v[4:8]))
		case nl.FRA_GOTO:
			out.Goto = int(binary.NativeEndian.Uint32(v))
		case nl.FRA_FLOW:
			out.Realm = binary.NativeEndian.Uint32(v)
		case nl.FRA_SUPPRESS_IFGROUP:
			if g := binary.NativeEndian.Uint32(v); g != 0xffffffff {
				out.SupIfgroup, out.HasSupIfgroup = g, true
			}
		case fraDSCP:
			out.DSCP, out.HasDSCP = int(v[0]), true
			if out.DSCPMask == 0 {
				out.DSCPMask = 0x3f
			}
		case fraDSCPMask:
			out.DSCPMask = int(v[0])
		case fraFlowLabel:
			out.FlowLabel = binary.BigEndian.Uint32(v)
		case fraFlowLabelMask:
			out.FlowLabelMask = binary.BigEndian.Uint32(v)
		}
	}
	if hasMask {
		out.Mask, out.HasMark = mask, true
	}
	return out, nil
}

// listRules reads every rule of both families. The netlink package's own parse has no flags, so
// it can't say a rule is detached, and it reads a one-byte protocol as four.
func listRules() ([]RuleInfo, error) {
	var out []RuleInfo
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		var msgs [][]byte
		var err error
		// A dump that ran into a change is read again: a rule missing from it would look like one to add.
		for try := 0; try < 5; try++ {
			req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP|unix.NLM_F_REQUEST)
			req.AddData(nl.NewIfInfomsg(fam))
			msgs, err = req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
			if !errors.Is(err, netlink.ErrDumpInterrupted) {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("reading rules: %w", err)
		}
		for _, m := range msgs {
			r, err := ruleFromAttrs(fam, m)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// Actual implements recon.Subsystem.
func (s *Rules) Actual(context.Context) (recon.State, error) {
	list, err := listRules()
	if err != nil {
		return nil, err
	}
	a := &RulesActual{Rules: make(map[string]RuleInfo, len(list)), Owned: map[string]bool{}, Prefs: map[string]int{}}
	for _, r := range list {
		a.Rules[r.Key()] = r
	}
	s.k.read(func(st *record) {
		for k := range st.Rules {
			a.Owned[k] = true
		}
		for k, v := range st.RulePrefs {
			a.Prefs[k] = v
		}
	})
	return a, nil
}

func portAttr(s string) []byte {
	a, b, ranged := strings.Cut(s, "-")
	lo, _ := strconv.Atoi(a)
	hi := lo
	if ranged {
		hi, _ = strconv.Atoi(b)
	}
	out := make([]byte, 4)
	binary.NativeEndian.PutUint16(out[0:2], uint16(lo))
	binary.NativeEndian.PutUint16(out[2:4], uint16(hi))
	return out
}

// sendRule sends one rule to the kernel. This is written out rather than left to the netlink
// package, which drops suppress_prefixlength on any table above 255, so the rule that keeps local
// networks local would go in with no suppression, by a test that found it. Everything the kernel
// compares a rule by is here, which a delete needs as much as an add.
func sendRule(cmd int, flags int, r *RuleSpec) error {
	req := nl.NewNetlinkRequest(cmd, unix.NLM_F_ACK|flags)
	hdr := nl.NewRtMsg() // the same shape as fib_rule_hdr, with action where the type goes
	hdr.Protocol, hdr.Scope, hdr.Table = 0, 0, 0
	hdr.Family = netlink.FAMILY_V4
	if r.Family == 6 {
		hdr.Family = netlink.FAMILY_V6
	}
	hdr.Type = uint8(r.Action)
	hdr.Tos = uint8(r.TOS)
	if r.Src.IsValid() {
		hdr.Src_len = uint8(r.Src.Bits())
	}
	if r.Dst.IsValid() {
		hdr.Dst_len = uint8(r.Dst.Bits())
	}
	req.AddData(hdr)
	u32 := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.NativeEndian.PutUint32(b, v)
		return b
	}
	add := func(kind int, b []byte) { req.AddData(nl.NewRtAttr(kind, b)) }
	add(nl.FRA_PRIORITY, u32(uint32(r.Pref)))
	add(nl.FRA_PROTOCOL, []byte{protoRule})
	if r.Src.IsValid() {
		add(nl.FRA_SRC, r.Src.Addr().AsSlice())
	}
	if r.Dst.IsValid() {
		add(nl.FRA_DST, r.Dst.Addr().AsSlice())
	}
	if r.IIF != "" {
		add(nl.FRA_IIFNAME, nl.ZeroTerminated(r.IIF))
	}
	if r.OIF != "" {
		add(nl.FRA_OIFNAME, nl.ZeroTerminated(r.OIF))
	}
	if r.HasMark {
		add(nl.FRA_FWMARK, u32(r.Mark))
		add(nl.FRA_FWMASK, u32(r.Mask))
	}
	if r.Action == frToTable {
		add(nl.FRA_TABLE, u32(r.Table))
		if r.Suppress >= 0 {
			add(nl.FRA_SUPPRESS_PREFIXLEN, u32(uint32(r.Suppress)))
		}
	}
	if r.IPProto != 0 {
		add(nl.FRA_IP_PROTO, []byte{uint8(r.IPProto)})
	}
	if r.SPort != "" {
		add(nl.FRA_SPORT_RANGE, portAttr(r.SPort))
	}
	if r.DPort != "" {
		add(nl.FRA_DPORT_RANGE, portAttr(r.DPort))
	}
	if r.UID != "" {
		a, b, _ := strings.Cut(r.UID, "-")
		lo, _ := strconv.ParseUint(a, 10, 32)
		hi, _ := strconv.ParseUint(b, 10, 32)
		add(nl.FRA_UID_RANGE, append(u32(uint32(lo)), u32(uint32(hi))...))
	}
	if r.Invert {
		hdr.Flags |= unix.FIB_RULE_INVERT
	}
	if r.Action == frGoto {
		add(nl.FRA_GOTO, u32(uint32(r.Goto)))
	}
	if r.Realm != 0 {
		add(nl.FRA_FLOW, u32(r.Realm))
	}
	if r.HasSupIfgroup {
		add(nl.FRA_SUPPRESS_IFGROUP, u32(r.SupIfgroup))
	}
	if r.HasDSCP {
		add(fraDSCP, []byte{uint8(r.DSCP)})
		add(fraDSCPMask, []byte{uint8(r.DSCPMask)})
	}
	if r.FlowLabelMask != 0 {
		be := func(v uint32) []byte {
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, v)
			return b
		}
		add(fraFlowLabel, be(r.FlowLabel))
		add(fraFlowLabelMask, be(r.FlowLabelMask))
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// Rule attributes newer than the netlink package, from fib_rules.h on linux-lts 6.18.
const (
	fraDSCP          = 25
	fraFlowLabel     = 26
	fraFlowLabelMask = 27
	fraDSCPMask      = 30
)

// Apply implements recon.Subsystem.
func (s *Rules) Apply(ctx context.Context, ops []recon.Op) (err error) {
	// Rules the pass adds or adopts go on record in one write before the first kernel call, and
	// removals come off after the kernel's, in one write at the end.
	var adds []string
	for _, op := range ops {
		if x, ok := op.Data.(ruleAction); ok {
			switch x.Do {
			case "create":
				adds = append(adds, x.Spec.Key())
			case "adopt":
				adds = append(adds, x.Key)
			}
		}
	}
	if err := s.k.updateIf(func(st *record) bool { return markAll(st.Rules, adds) }); err != nil {
		return err
	}
	defer func() {
		if ferr := s.k.flush(); err == nil {
			err = ferr
		}
	}()
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		x, ok := op.Data.(ruleAction)
		if !ok {
			return fmt.Errorf("%s: not a rule op", op.Object)
		}
		if err := s.applyOne(ctx, x); err != nil {
			return fmt.Errorf("%s: %w", op.Object, err)
		}
	}
	return nil
}

func (s *Rules) add(r RuleSpec) error {
	key := r.Key()
	if err := s.k.updateIf(func(st *record) bool { return markAll(st.Rules, []string{key}) }); err != nil {
		return err
	}
	// Not NLM_F_EXCL. To that test the kernel takes what a new rule leaves unset as matching anything,
	// so a wider rule at the preference of the one it replaces would be refused, and then the old
	// one removed, leaving neither. The plan has already looked to see that it's not there.
	return sendRule(unix.RTM_NEWRULE, unix.NLM_F_CREATE, &r)
}

func (s *Rules) applyOne(ctx context.Context, x ruleAction) error {
	switch x.Do {
	case "create":
		return s.add(x.Spec)
	case "adopt":
		return s.k.updateIf(func(st *record) bool { return markAll(st.Rules, []string{x.Key}) })
	case "forget":
		s.k.later(func(st *record) { delete(st.Rules, x.Key) })
		return nil
	case "prefs":
		return s.k.update(func(st *record) { st.RulePrefs = x.Prefs })
	case "remove":
		err := sendRule(unix.RTM_DELRULE, 0, &x.Spec)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		s.k.later(func(st *record) { delete(st.Rules, x.Key) })
		return nil
	case "ensure":
		// The full apply: every rule wanted is there, and the rest of what's ours is gone.
		got, err := s.Actual(ctx)
		if err != nil {
			return err
		}
		for _, op := range s.Plan(x.D, got) {
			if err := s.applyOne(ctx, op.Data.(ruleAction)); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("unknown action %s", x.Do)
}

// Status.

// StatusPaths implements recon.StatusSource.
func (s *Routes) StatusPaths() []string {
	return []string{routing.Table.Path, ipfam.Route4, ipfam.Route6}
}

// Status implements recon.StatusSource.
func (s *Routes) Status(ctx context.Context, r schema.EffRow) (map[string]any, error) {
	statusReads.routes.Add(1)
	a, err := s.statusActual(r.Path() == routing.Table.Path)
	if err != nil {
		return nil, err
	}
	d := s.k.lastRoutes.Load()
	if d == nil {
		d = &RoutesDesired{}
	}
	if r.Path() == routing.Table.Path {
		return s.tableStatus(r, d, a, nil), nil
	}
	return s.routeStatus(r, d, a, newRouteIndex(d, a)), nil
}

// StatusRows implements recon.ListStatusSource: the kernel's routes are read once, and a table's
// routes counted once for every table, for all the rows of the listing.
func (s *Routes) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	out := make([]recon.RowStatus, len(rows))
	statusReads.routes.Add(1)
	a, err := s.statusActual(path == routing.Table.Path)
	if err != nil {
		for i := range out {
			out[i].Err = err
		}
		return out
	}
	d := s.k.lastRoutes.Load()
	if d == nil {
		d = &RoutesDesired{}
	}
	var counts map[uint32][2]int
	ix := newRouteIndex(d, a) // once for the listing, not once for each row
	for i, r := range rows {
		if r.Path() == routing.Table.Path {
			if counts == nil {
				counts = tableRouteCounts(a)
			}
			out[i].Status = s.tableStatus(r, d, a, counts)
		} else {
			out[i].Status = s.routeStatus(r, d, a, ix)
		}
	}
	return out
}

// routeIndex is what a listing of routes asks of every row: the wanted route of a row, the lowest metric
// for a table and destination, and the resolver. Built once for a listing.
type routeIndex struct {
	spec   map[string]*RouteSpec
	lowest map[routeDest]uint32
	// boot says the lowest at a destination is the boot's management default (A-5134).
	boot map[routeDest]bool
	rs   *resolver
	// dups are the routes the kernel keeps beside the one under a key, for another interface (A-5361).
	dups map[string][]KernelRoute
}

// kernelRoutes are the kernel's routes with a key: the one indexed, then those kept beside it.
func (ix *routeIndex) kernelRoutes(a *RoutesActual, key string) []KernelRoute {
	var out []KernelRoute
	if r, ok := a.Routes[key]; ok {
		out = append(out, r)
	}
	return append(out, ix.dups[key]...)
}

type routeDest struct {
	table uint32
	dst   netip.Prefix
}

func newRouteIndex(d *RoutesDesired, a *RoutesActual) *routeIndex {
	ix := &routeIndex{spec: map[string]*RouteSpec{}, lowest: make(map[routeDest]uint32, len(a.Routes)), boot: map[routeDest]bool{}, rs: newResolver(d, a.World)}
	for i := range d.Routes {
		if k := d.Routes[i].Kind; k == "static" || k == "ppp" {
			for _, id := range d.Routes[i].Rows {
				ix.spec[id] = &d.Routes[i]
			}
		}
	}
	for _, r := range a.Dups {
		if ix.dups == nil {
			ix.dups = map[string][]KernelRoute{}
		}
		ix.dups[r.Key] = append(ix.dups[r.Key], r)
	}
	for k := range a.Routes {
		r := a.Routes[k]
		key := routeDest{r.Table, r.Dst}
		if m, ok := ix.lowest[key]; !ok || r.Metric < m {
			ix.lowest[key] = r.Metric
			ix.boot[key] = r.Proto == protoBootMgmt
		}
	}
	return ix
}

// lowestBoot says what beats this route at its destination is the boot's management default.
func (ix *routeIndex) lowestBoot(got *KernelRoute) bool {
	return ix.boot[routeDest{got.Table, got.Dst}]
}

// isLowest reports whether nothing in the kernel beats this route for its destination.
func (ix *routeIndex) isLowest(got *KernelRoute) bool {
	m, ok := ix.lowest[routeDest{got.Table, got.Dst}]
	return !ok || m >= got.Metric
}

// tableRouteCounts is how many IPv4 and IPv6 routes each table holds.
func tableRouteCounts(a *RoutesActual) map[uint32][2]int {
	out := map[uint32][2]int{}
	for k := range a.Routes {
		r := a.Routes[k]
		c := out[r.Table]
		if r.Dst.Addr().Is4() {
			c[0]++
		} else {
			c[1]++
		}
		out[r.Table] = c
	}
	return out
}

func flagWords(f int) []string {
	out := []string{}
	if f&flagDead != 0 {
		out = append(out, "dead")
	}
	if f&flagOnlink != 0 {
		out = append(out, "onlink")
	}
	if f&flagLinkdown != 0 {
		out = append(out, "linkdown")
	}
	if f&unix.RTNH_F_OFFLOAD != 0 {
		out = append(out, "offload")
	}
	return out
}

func kernelScopeWord(s int) string {
	switch s {
	case scopeGlobal:
		return "global"
	case scopeSite:
		return "site"
	case scopeLink:
		return "link"
	case scopeHost:
		return "host"
	}
	return strconv.Itoa(s)
}

func hopWords(r *KernelRoute) []string {
	out := []string{}
	for _, h := range r.Hops {
		s := ""
		if h.Gw.IsValid() {
			s = "via " + h.Gw.String() + " "
		}
		s += "dev " + h.Dev + " weight " + strconv.Itoa(h.Weight)
		if w := flagWords(h.Flags); len(w) > 0 {
			s += " " + strings.Join(w, ",")
		}
		out = append(out, s)
	}
	return out
}

func (s *Routes) routeStatus(row schema.EffRow, d *RoutesDesired, a *RoutesActual, ix *routeIndex) map[string]any {
	out := map[string]any{"origin": "static", "dynamic": false, "active": false, "installed": false, "inactive-reason": "", "table": row.Get("routing-table").Str(),
		"distance": row.Get("distance").Int(), "metric": row.Get("distance").Int() * 1000, "immediate-gw": "", "immediate-interface": "", "hop-interfaces": []string{}, "local-address": "", "recursion-chain": []string{},
		"kernel-scope": "", "next-hops": []string{}, "ecmp": false, "flags": []string{}, "shared-next-hops": []string{}, "check-state": "none", "check-latency": "", "check-detail": "", "owner": routeOwner(row), "flushed-connections": 0, "last-flush": "", "flush-state": "none", "flush-progress": ""}
	if c := row.Get("check").Str(); c != "" {
		st := s.k.checks.statusOf(c)
		out["check-state"], out["check-latency"] = st["state"], st["latency"]
		// How the check's targets stand, so a route out says why (A-5172).
		out["check-detail"] = s.k.checks.detail(c)
	} else if row.Get("check-gateway").IsWord("icmp") {
		if g := row.Get("gateway").Items(); len(g) > 0 {
			st := s.k.checks.statusOf(implicitCheck(row.ID, g[0].Str()))
			out["check-state"], out["check-latency"] = st["state"], st["latency"]
		}
	}
	if !row.Enabled() {
		out["inactive-reason"] = "disabled"
		return out
	}
	spec := ix.spec[row.ID]
	if spec == nil {
		out["inactive-reason"] = "apply-error: not compiled yet"
		return out
	}
	out["table"] = spec.TableName
	state, progress, last := s.k.flushQ.status(spec.Key)
	out["flush-state"], out["flush-progress"] = state, progress
	if last != nil {
		out["flushed-connections"], out["last-flush"] = last.Count, last.String()
	}
	// A route merged from several rows is shown, in each row, as the row's own part of it (A-5390).
	own := rowSpec(spec, row.ID)
	res := ix.rs.resolve(own)
	if res.Reason != "" {
		out["inactive-reason"] = res.Reason
	}
	chain := []string{}
	chain = append(chain, res.Chain...)
	out["recursion-chain"] = chain
	if len(res.Hops) > 0 {
		out["immediate-interface"] = res.Hops[0].Dev
		if res.Hops[0].Gw.IsValid() {
			out["immediate-gw"] = res.Hops[0].Gw.String()
		}
	}
	got, there := a.Routes[spec.Key]
	shared := []string{}
	switch {
	case own != spec:
		// The row's own hops in the route, and the other rows' hops there named apart (A-5391).
		r, mine, others, ok := rowKernelRoute(ix.kernelRoutes(a, spec.Key), ownFlatHops(own, res))
		got, there = r, ok
		got.Hops = mine
		shared = hopWords(&KernelRoute{Hops: others})
	case len(ix.dups[spec.Key]) > 0:
		// The kernel keeps more than one route with the key (IPv6, one for each interface): the row's is the
		// one with its hops, whole; with none, the one under the key, as before (A-5392).
		if r, _, _, ok := rowKernelRoute(ix.kernelRoutes(a, spec.Key), ownFlatHops(own, res)); ok {
			got = r
		}
	}
	out["shared-next-hops"] = shared
	if !there {
		return out
	}
	out["installed"] = true
	out["origin"] = originOf(got.Proto, got.Metric)
	out["dynamic"] = got.Proto != protoStatic
	out["metric"], out["distance"] = got.Metric, got.Metric/1000
	if got.PrefSrc.IsValid() {
		out["local-address"] = got.PrefSrc.String()
	}
	out["kernel-scope"] = kernelScopeWord(got.Scope)
	out["next-hops"] = hopWords(&got)
	out["ecmp"] = len(got.Hops) > 1
	// Every hop's interface, as the route view lists them (A-2063); the schema declares the field on the row too.
	out["hop-interfaces"] = hopInterfaces(&got)
	flags := got.Flags
	for _, h := range got.Hops {
		flags |= h.Flags
	}
	out["flags"] = flagWords(flags)
	if len(got.Hops) > 0 {
		out["immediate-interface"] = got.Hops[0].Dev
		out["immediate-gw"] = ""
		if got.Hops[0].Gw.IsValid() {
			out["immediate-gw"] = got.Hops[0].Gw.String()
		}
	}
	usable := false
	for _, h := range got.Hops {
		if h.Flags&(flagLinkdown|flagDead) == 0 {
			usable = true
		}
	}
	switch {
	case got.Type == "unicast" && !usable:
		out["inactive-reason"] = "no-carrier"
	case !ix.isLowest(&got):
		out["inactive-reason"] = "higher-metric"
		if ix.lowestBoot(&got) {
			// The boot's management default wins, with management-from=boot: say so (A-5134).
			out["inactive-reason"] = "boot-route"
		}
	default:
		out["active"] = true
		out["inactive-reason"] = ""
	}
	return out
}

func (s *Routes) tableStatus(row schema.EffRow, d *RoutesDesired, a *RoutesActual, counts map[uint32][2]int) map[string]any {
	out := map[string]any{"id": 0, "used": false, "referenced-by": []string{}, "vrf": "", "terminal-installed": "not required", "route-count-ipv4": 0, "route-count-ipv6": 0, "bird-tables": []string{}}
	var id uint32
	for _, t := range d.Tables {
		if t.Name == row.Get("name").Str() && !t.Managed {
			id = t.ID
		}
	}
	out["id"] = id
	refs := []string{}
	e := row.Effective()
	for _, r := range ipfam.EffRoutes(e) {
		if r.Get("routing-table").Str() == row.ID {
			refs = append(refs, "route "+r.Get("dst-address").Str())
		}
	}
	for _, r := range e.Rows(routing.Rule.Path) {
		if r.Get("table").Str() == row.ID {
			refs = append(refs, "rule "+r.ID)
		}
	}
	for _, r := range e.Rows(routing.Check.Path) {
		if r.Get("routing-table").Str() == row.ID {
			refs = append(refs, "check "+r.Get("name").Str())
		}
	}
	out["referenced-by"] = refs
	out["used"] = len(refs) > 0
	if counts == nil {
		counts = tableRouteCounts(a)
	}
	out["route-count-ipv4"], out["route-count-ipv6"] = counts[id][0], counts[id][1]
	var words []string
	for i := range d.Routes {
		r := &d.Routes[i]
		if r.Table != id || r.Metric != terminalMetric {
			continue
		}
		_, there := a.Routes[r.Key]
		words = append(words, fmt.Sprintf("ipv%d %s", r.Family(), yesNoWord(there)))
	}
	if len(words) > 0 {
		sort.Strings(words)
		out["terminal-installed"] = strings.Join(words, ", ")
	}
	return out
}

func yesNoWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ViewPaths implements recon.ViewSource.
func (s *Routes) ViewPaths() []string {
	return []string{routing.Table.Path, ipfam.Route4, ipfam.Route6}
}

// View implements recon.ViewSource. /ip/route and /ipv6/route are the kernel's whole table of their family, every
// origin, and
// /routing/table every table, with the built-in and managed ones marked read-only.
//
// The route view takes dst-address and table to answer for one destination: the trigger's route
// condition reads that every second, and a read of the whole table for it, a million routes on a
// box with a full table, never finished. Only the destination's family is dumped, only the messages for
// that destination are parsed, and the read stands until a route event says it changed.
func (s *Routes) View(ctx context.Context, path string, query map[string]string) ([]map[string]any, error) {
	if _, probe := query["probe"]; probe {
		return nil, nil // Engine.HasView only asks whether anything answers for the path
	}
	d := s.k.lastRoutes.Load()
	if d == nil {
		d = &RoutesDesired{}
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	managed := map[uint32]bool{}
	for _, t := range d.Tables {
		names[t.ID] = t.Name
		managed[t.ID] = t.Managed
	}
	var a *RoutesActual
	var q routeViewQuery
	if ipfam.IsRoutePath(path) {
		var err error
		if q, err = parseRouteViewQuery(query, names, map[string]int{ipfam.Route4: 4, ipfam.Route6: 6}[path]); err != nil {
			return nil, err
		}
		if pr := recon.PageRequestFrom(ctx); pr != nil && !q.narrow() {
			// A page of the whole table: streamed from the kernel, so the memory is the page's, not the table's.
			links, err := readLinks()
			if err != nil {
				return nil, fmt.Errorf("reading links: %w", err)
			}
			return nil, s.streamRouteView(links, names, managed, q, pr)
		}
		if q.narrow() {
			links, err := readLinks()
			if err != nil {
				return nil, fmt.Errorf("reading links: %w", err)
			}
			list, err := s.k.viewRoutes(links, q)
			if err != nil {
				return nil, err
			}
			routes, dups := indexRoutesDups(list)
			a = &RoutesActual{Routes: routes, Dups: dups, Owned: map[string]bool{}}
			s.k.read(func(st *record) {
				for k := range st.Routes {
					a.Owned[k] = true
				}
			})
		}
	}
	if a == nil {
		got, err := s.actualWithin(ctx, true)
		if err != nil {
			return nil, err
		}
		a = got.(*RoutesActual)
	}
	if path == routing.Table.Path {
		ids := make([]uint32, 0, len(names))
		for id := range names {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		out := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			kind := "config"
			if id == tableMain || id == tableLocal || id == tableDefault {
				kind = "built-in"
			} else if managed[id] {
				kind = "managed"
			}
			v4, v6, terminal := 0, 0, false
			for k := range a.Routes {
				r := a.Routes[k]
				if r.Table != id {
					continue
				}
				if r.Dst.Addr().Is4() {
					v4++
				} else {
					v6++
				}
				terminal = terminal || r.Metric == terminalMetric
			}
			out = append(out, map[string]any{"name": names[id], "id": id, "kind": kind, "read-only": kind != "config", "route-count-ipv4": v4, "route-count-ipv6": v6, "terminal": terminal})
		}
		return out, nil
	}
	return routeViewRowsPaged(a, names, managed, q, recon.PageRequestFrom(ctx))
}

// ActionPaths implements recon.ActionSource.
func (s *Routes) ActionPaths() []string {
	return []string{routing.Table.Path, ipfam.Route4, ipfam.Route6, routing.Rule.Path}
}

// Action implements recon.ActionSource.
func (s *Routes) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	// A lookup asks the kernel with one route get and reads nothing of the table: it is answered before the whole
	// table is read and parsed for it.
	if name == "lookup" {
		return kernelLookup(args)
	}
	got, err := s.Actual(ctx)
	if err != nil {
		return nil, err
	}
	a := got.(*RoutesActual)
	d := s.k.lastRoutes.Load()
	if d == nil {
		d = &RoutesDesired{}
	}
	switch name {
	case "show-routes":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this needs a table")
		}
		var id uint32
		for _, t := range d.Tables {
			if t.Name == row.Get("name").Str() {
				id = t.ID
			}
		}
		list := []string{}
		for _, k := range sortedKeys(a.Routes) {
			r := a.Routes[k]
			if r.Table == id {
				list = append(list, k+" "+r.Type+" "+strings.Join(hopWords(&r), "; "))
			}
		}
		return map[string]any{"table": id, "routes": list}, nil
	case "explain", "reapply":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this needs a route")
		}
		var spec *RouteSpec
		for i := range d.Routes {
			for _, id := range d.Routes[i].Rows {
				if id == row.ID {
					spec = &d.Routes[i]
				}
			}
		}
		if spec == nil {
			reason := "disabled"
			if row.Enabled() {
				reason = "apply-error: not compiled yet"
			}
			return map[string]any{"reason": reason, "result": reason}, nil
		}
		rs := newResolver(d, a.World)
		res := rs.resolve(spec)
		if name == "explain" {
			cands := []string{}
			for _, h := range spec.Hops {
				if h.Addr.IsValid() {
					for _, c := range a.World.Connected {
						if c.Prefix.Contains(h.Addr) {
							cands = append(cands, "connected "+c.Prefix.String()+" on "+c.Iface)
						}
					}
					for _, r := range rs.byTable[spec.Table] {
						if r.Key != spec.Key && r.Dst.Contains(h.Addr) {
							cands = append(cands, fmt.Sprintf("%s, scope %d against target-scope %d", r.Key, r.Scope, spec.TargetScope))
						}
					}
				}
			}
			return map[string]any{"reason": res.Reason, "chain": res.Chain, "candidates": cands, "installed": a.Routes[spec.Key].Key != ""}, nil
		}
		if res.Reason != "" {
			return map[string]any{"result": res.Reason}, nil
		}
		links, err := readLinks()
		if err != nil {
			return nil, err
		}
		// The same test as a commit's: a route at this key that isn't Flintwall's and differs is left alone
		// And the route is on record before it is written.
		if reapplyConflicts(spec, &res, a) {
			return map[string]any{"result": "conflict: the kernel has a route with this destination and metric that isn't Flintwall's"}, nil
		}
		if err := s.k.ownRoute(spec.Key); err != nil {
			return map[string]any{"result": "apply-error: " + err.Error()}, nil
		}
		if err := writeRoute(spec, &res, links); err != nil {
			return map[string]any{"result": "apply-error: " + err.Error()}, nil
		}
		return map[string]any{"result": "ok"}, nil
	}
	return nil, recon.ErrNoAction
}

// kernelLookup asks the kernel, and then says which rule that came from, by walking the kernel's
// own list with the same selectors. The kernel doesn't say itself.
func kernelLookup(args map[string]any) (map[string]any, error) {
	s, _ := args["destination"].(string)
	dst, err := netip.ParseAddr(s)
	if err != nil {
		return nil, recon.BadArg("destination", "E-NET-7", "destination must be an address")
	}
	opt := &netlink.RouteGetOptions{}
	src := netip.Addr{}
	if v, ok := args["source"].(string); ok {
		if src, err = netip.ParseAddr(v); err != nil {
			return nil, recon.BadArg("source", "E-NET-7", "source must be an address")
		}
		opt.SrcAddr = netipToIP(src)
	}
	mark := uint32(0)
	if v, ok := args["mark"]; ok {
		mark = toUint32(v)
		opt.Mark = mark
	}
	iif, _ := args["interface"].(string)
	if iif != "" {
		opt.Iif = iif
	}
	if v, ok := args["uid"]; ok {
		u := toUint32(v)
		opt.UID = &u
	}
	out := map[string]any{"destination": dst.String(), "result": "", "table": 0, "interface": "", "gateway": "", "source": "", "rule": ""}
	list, err := netlink.RouteGetWithOptions(netipToIP(dst), opt)
	var table uint32
	if err != nil {
		out["result"] = err.Error()
	} else if len(list) > 0 {
		r := list[0]
		table = uint32(r.Table)
		out["result"] = "ok"
		out["table"] = r.Table
		if l, e := net.InterfaceByIndex(r.LinkIndex); e == nil {
			out["interface"] = l.Name
		}
		if r.Gw != nil {
			out["gateway"] = ipOf(r.Gw).String()
		}
		if r.Src != nil {
			out["source"] = ipOf(r.Src).String()
		}
	}
	rules, rerr := listRules()
	if rerr != nil {
		return nil, rerr
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Pref < rules[j].Pref })
	fam := familyInt(dst)
	for i := range rules {
		r := &rules[i]
		if r.Family != fam || !ruleMatches(r, dst, src, mark, iif, opt.UID != nil) {
			continue
		}
		if r.Action != frToTable || r.Table == table {
			out["rule"] = r.Key()
			break
		}
	}
	return out, nil
}

func toUint32(v any) uint32 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return uint32(i)
	case float64:
		return uint32(n)
	case int64:
		return uint32(n)
	case int:
		return uint32(n)
	}
	return 0
}

func ruleMatches(r *RuleInfo, dst, src netip.Addr, mark uint32, iif string, uid bool) bool {
	if r.Dst.IsValid() && !r.Dst.Contains(dst) {
		return false
	}
	if r.Src.IsValid() && (!src.IsValid() || !r.Src.Contains(src)) {
		return false
	}
	if r.HasMark && mark&r.Mask != r.Mark&r.Mask {
		return false
	}
	want := iif
	if want == "" {
		want = "lo"
	}
	if r.IIF != "" && r.IIF != want {
		return false
	}
	// A selector a lookup wasn't told about can't be said to have matched.
	return r.OIF == "" && r.IPProto == 0 && r.SPort == "" && r.DPort == "" && r.TOS == 0 && (r.UID == "" || uid)
}

// StatusPaths implements recon.StatusSource.
func (s *Rules) StatusPaths() []string { return []string{routing.Rule.Path} }

// Status implements recon.StatusSource.
func (s *Rules) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	sh, err := s.readRules()
	if err != nil {
		return nil, err
	}
	return s.ruleStatus(row, sh)
}

// ruleListing is what the rows of one status listing share: the kernel's rule list, in order,
// and the terminal routes in place, which is read the first time a row needs it.
type ruleListing struct {
	rows    int // how many rows the listing has, 1 for a row asked alone
	list    []RuleInfo
	all     []string
	byKey   map[string]RuleInfo
	gr      []KernelRoute
	grErr   error
	grReads bool
	// wanted and inPlace index the terminal routes once for the listing, so a rule row looks its table up
	// rather than walking every route.
	wanted  map[uint32]bool
	inPlace map[terminalKey]bool
}

type terminalKey struct {
	table  uint32
	family int
}

// wantedTerminals are the tables the wanted routes put a terminal route in.
func (sh *ruleListing) wantedTerminals(routes *RoutesDesired) map[uint32]bool {
	if sh.wanted == nil {
		sh.wanted = map[uint32]bool{}
		for j := range routes.Routes {
			if t := &routes.Routes[j]; t.Metric == terminalMetric {
				sh.wanted[uint32(t.Table)] = true
			}
		}
	}
	return sh.wanted
}

// kernelRoutes reads the kernel's routes the first time a row needs them.
func (sh *ruleListing) kernelRoutes(s *Rules) ([]KernelRoute, error) {
	if !sh.grReads {
		sh.gr, sh.grErr = s.k.statusRoutesNow()
		sh.grReads = true
	}
	return sh.gr, sh.grErr
}

// terminalsInPlace are the (table, family) pairs the kernel has a terminal route in.
func (sh *ruleListing) terminalsInPlace() map[terminalKey]bool {
	if sh.inPlace == nil {
		sh.inPlace = map[terminalKey]bool{}
		for i := range sh.gr {
			if g := &sh.gr[i]; g.Metric == terminalMetric {
				sh.inPlace[terminalKey{uint32(g.Table), familyInt(g.Dst.Addr())}] = true
			}
		}
	}
	return sh.inPlace
}

// ruleListRows is the most rows of a listing that each carry the kernel's whole rule list.
const ruleListRows = 10

func (s *Rules) readRules() (*ruleListing, error) {
	statusReads.rules.Add(1)
	list, err := statusKernel.rules()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Pref < list[j].Pref })
	sh := &ruleListing{list: list, all: make([]string, 0, len(list)), byKey: map[string]RuleInfo{}}
	for i := range list {
		sh.all = append(sh.all, list[i].Key())
		sh.byKey[list[i].Key()] = list[i]
	}
	return sh, nil
}

// StatusRows implements recon.ListStatusSource: the kernel's rules are read once for every row.
func (s *Rules) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	out := make([]recon.RowStatus, len(rows))
	sh, err := s.readRules()
	if sh != nil {
		sh.rows = len(rows)
	}
	for i, r := range rows {
		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].Status, out[i].Err = s.ruleStatus(r, sh)
	}
	return out
}

func (s *Rules) ruleStatus(row schema.EffRow, sh *ruleListing) (map[string]any, error) {
	byKey, all := sh.byKey, sh.all
	out := map[string]any{"kernel-preference": "", "table-id": 0, "fwmark-value": 0, "fwmask-value": 0, "installed": "", "detached": false, "terminal-state": "", "kernel-rule-list": []string{}, "invalid-reason": ""}
	// Every row of a listing would carry the same whole list, rows times rules in one response, so a
	// listing of more than ruleListRows rows leaves it out. A row asked alone has it, and
	// the path's kernel view lists the rules once.
	if sh.rows <= ruleListRows {
		out["kernel-rule-list"] = all
	}
	d := s.k.lastRules.Load()
	if d == nil {
		return out, nil
	}
	if !row.Enabled() {
		out["invalid-reason"] = "disabled"
		if p, ok := d.Prefs[row.ID]; ok {
			out["kernel-preference"] = "kept: " + strconv.Itoa(p)
		}
		return out, nil
	}
	var prefs, installed []string
	for i := range d.Rules {
		r := &d.Rules[i]
		if r.Owner != row.ID {
			continue
		}
		got, there := byKey[r.Key()]
		installed = append(installed, fmt.Sprintf("ipv%d %s", r.Family, yesNoWord(there)))
		if there {
			prefs = append(prefs, fmt.Sprintf("ipv%d %d", r.Family, got.Pref))
			out["detached"] = out["detached"].(bool) || got.Detached
		}
		out["table-id"] = r.Table
		if r.HasMark {
			out["fwmark-value"], out["fwmask-value"] = r.Mark, r.Mask
		}
		if row.Get("action").IsWord("lookup-only-in-table") {
			if routes := s.k.lastRoutes.Load(); routes != nil {
				state := "no terminal in what's wanted"
				if sh.wantedTerminals(routes)[r.Table] {
					state = "wanted"
					if _, err := sh.kernelRoutes(s); err != nil {
						// A failed read is not "wanted" and not "missing": the row says it does not know.
						state = "unknown: the kernel's routes could not be read"
					} else {
						state = "missing"
						if sh.terminalsInPlace()[terminalKey{r.Table, r.Family}] {
							state = "in place"
						}
					}
				}
				out["terminal-state"] = state
			}
		}
	}
	out["kernel-preference"] = strings.Join(prefs, ", ")
	out["installed"] = strings.Join(installed, ", ")
	return out, nil
}

func listRoutesNow() ([]KernelRoute, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	return listRoutes(links)
}

// ViewPaths implements recon.ViewSource.
func (s *Rules) ViewPaths() []string { return []string{routing.Rule.Path} }

// View implements recon.ViewSource: the kernel's whole list, in order, saying who wrote each one.
// Generated rules are read-only here, and every other surface shows only rows.
func (s *Rules) View(ctx context.Context, _ string, _ map[string]string) ([]map[string]any, error) {
	list, err := listRules()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Pref != list[j].Pref {
			return list[i].Pref < list[j].Pref
		}
		return list[i].Family < list[j].Family
	})
	byKey := map[string]*RuleSpec{}
	if d := s.k.lastRules.Load(); d != nil {
		for i := range d.Rules {
			byKey[d.Rules[i].Key()] = &d.Rules[i]
		}
	}
	out := make([]map[string]any, 0, len(list))
	for i := range list {
		r := &list[i]
		origin := "external"
		switch spec := byKey[r.Key()]; {
		case spec != nil && spec.Generated:
			origin = "generated"
		case spec != nil:
			origin = "config"
		case r.Proto == protoKernel:
			origin = "kernel"
		}
		row := map[string]any{"preference": r.Pref, "family": fmt.Sprintf("ipv%d", r.Family), "rule": r.Key(), "origin": origin, "read-only": origin != "config", "detached": r.Detached, "action": actionWord(r.Action)}
		if r.Action == frToTable {
			row["table"] = r.Table
		}
		if spec := byKey[r.Key()]; spec != nil {
			row["because"] = spec.Because
		}
		out = append(out, row)
	}
	return out, nil
}

// returnStatus fills in an interface's return-path status.
func (k *Kernel) returnStatus(out map[string]any, name string, only int) {
	out["effective-return-path"] = "routes: fewer than two interfaces have a default route, so nothing is compiled"
	d := k.lastRoutes.Load()
	if d == nil {
		return
	}
	for _, r := range d.Return {
		if r.Iface != name || !r.Pins(only) {
			continue
		}
		out["effective-return-path"] = "same-interface: " + r.Why
		if k.ReturnDropped != nil {
			out["return-dropped"] = k.ReturnDropped(name)
		}
		if k.WANGuardDropped != nil {
			out["wan-guard-dropped"] = k.WANGuardDropped(name)
		}
		parts := []string{}
		list, listErr := k.statusRoutesNow() // once for both families, from the read the status readers share
		for _, fam := range []int{only} {
			word := "only its blackhole, so replies are dropped"
			table := r.Table4
			dst := netip.MustParsePrefix("0.0.0.0/0")
			if fam == 6 {
				table, dst = r.Table6, netip.MustParsePrefix("::/0")
			}
			if listErr == nil {
				for i := range list {
					if list[i].Table == table && list[i].Dst == dst && list[i].Metric == managedMetric && len(list[i].Hops) > 0 {
						word = "default via "
						if list[i].Hops[0].Gw.IsValid() {
							word += list[i].Hops[0].Gw.String() + " "
						}
						word += "dev " + list[i].Hops[0].Dev
					}
				}
			}
			parts = append(parts, returnTableName(name, fam)+": "+word)
		}
		out["return-table"] = strings.Join(parts, ", ")
	}
}

// watchRoutes tells the watcher when a route or rule changes. It's up when this returns, so nothing
// after that is missed. An overflow ends the subscription, and a full pass covers what was lost.
func (k *Kernel) watchRoutes(ctx context.Context, send func(state.Change)) error {
	open := func() (*nl.NetlinkSocket, error) {
		return nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV6_RULE)
	}
	sub, err := open()
	if err != nil {
		return fmt.Errorf("subscribing to route events: %w", err)
	}
	var current atomic.Pointer[nl.NetlinkSocket]
	current.Store(sub)
	k.routeEv.anySeq.Add(1)
	k.routeEv.watching.Store(true)
	go func() {
		<-ctx.Done()
		k.routeEv.watching.Store(false)
		current.Load().Close()
	}()
	go func() {
		for {
			msgs, _, err := current.Load().Receive()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				k.routeEv.watching.Store(false)
				k.routeEv.anySeq.Add(1)
				current.Load().Close()
				for {
					s2, err := open()
					if err == nil {
						current.Store(s2)
						k.routeEv.anySeq.Add(1)
						k.routeEv.watching.Store(true)
						break
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Second):
					}
				}
				send(state.Change{What: "the route event subscription restarted", Carrier: "route events may have been lost, so a full pass follows"})
				continue
			}
			k.handleRouteMsgs(msgs, send)
		}
	}()
	return nil
}

// ToolReplyRule is the second rule a tool needs on IPv4: replies are checked for a way back to their
// source, with no mark, and the main table may have none. A rule for the target's address from the
// loopback interface sends that check to the same table, as the health checks' private paths do.
func ToolReplyRule(add bool, pref int, target netip.Addr, table uint32) error {
	r := RuleSpec{Family: 4, Pref: pref, Action: frToTable, Table: table, Dst: netip.PrefixFrom(target, 32), IIF: "lo", Suppress: -1}
	if add {
		return sendRule(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, &r)
	}
	return sendRule(unix.RTM_DELRULE, 0, &r)
}

// SweepToolRules removes the diagnostic tools' temporary rules that no run holds: a rule in
// ToolPrefLo to ToolPrefHi that is the tools' mark rule (under mask) or their reply rule (a /32
// destination, from lo), and whose preference held says is not a live run's. A run cut short by the
// core going away leaves them. It returns how many it removed.
func SweepToolRules(mask uint32, held func(pref int) bool) (int, error) {
	list, err := listRules()
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, r := range list {
		if r.Pref < ToolPrefLo || r.Pref > ToolPrefHi || r.Action != frToTable || held(r.Pref) {
			continue
		}
		markRule := r.HasMark && r.Mask == mask
		replyRule := r.Family == 4 && r.IIF == "lo" && r.Dst.IsValid() && r.Dst.Bits() == 32
		if !markRule && !replyRule {
			continue
		}
		if err := sendRule(unix.RTM_DELRULE, 0, &r.RuleSpec); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// ToolRule adds or removes the temporary rule a diagnostic tool uses to probe by one table: packets
// with this mark, under the mask, look the table up (A-308). It is the rule the routing audit's
// probes use, with the same kernel call, and it is gone when the run ends.
func ToolRule(add bool, family, pref int, mark, mask, table uint32) error {
	r := RuleSpec{Family: family, Pref: pref, Action: frToTable, Table: table, Mark: mark, Mask: mask, HasMark: true, Suppress: -1}
	if add {
		return sendRule(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, &r)
	}
	return sendRule(unix.RTM_DELRULE, 0, &r)
}
