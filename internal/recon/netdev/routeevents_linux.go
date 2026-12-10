package netdev

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/state"
)

// rtAttrs calls f for each attribute of a route message's payload, which starts after the 12-byte
// rtmsg. It stops on a short or malformed one, as the kernel's own parsing would.
func rtAttrs(b []byte, f func(typ uint16, v []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		f(binary.NativeEndian.Uint16(b[2:]), b[4:n])
		if (n+3)&^3 > len(b) {
			return
		}
		b = b[(n+3)&^3:]
	}
}

// worth says whether a route message (an rtmsg and its attributes, as the kernel sends it) is worth
// a pass. It is, unless it is a route another daemon owns (BIRD, a router advertisement, a DHCP
// client), is not a default route, and shares no key with a route the core has or wants. Anything it
// can't read counts: a drop is only for what is plainly nobody's business here.
func (e *routeEvents) worth(m []byte) bool {
	set := e.managed.Load()
	if set == nil {
		return true
	}
	return worthIn(*set, m)
}

// worthIn is worth against one set of keys. The lean read keeps by it too (A-1360), so a pass reads
// exactly the routes whose events it is asked for by.
func worthIn(set map[string]struct{}, m []byte) bool {
	if len(m) < 12 {
		return true
	}
	switch m[5] {
	case protoBird, protoRA, protoDHCP:
	default:
		return true
	}
	dstLen := int(m[1])
	if dstLen == 0 {
		return true // a default route: the return paths follow it
	}
	fam := int(m[0])
	if fam != unix.AF_INET && fam != unix.AF_INET6 {
		return true
	}
	table := uint32(m[4])
	var dst, src netip.Addr
	var metric uint32
	rtAttrs(m[12:], func(typ uint16, v []byte) {
		switch typ {
		case unix.RTA_TABLE:
			if len(v) >= 4 {
				table = binary.NativeEndian.Uint32(v)
			}
		case unix.RTA_PRIORITY:
			if len(v) >= 4 {
				metric = binary.NativeEndian.Uint32(v)
			}
		case unix.RTA_DST:
			dst, _ = netip.AddrFromSlice(v)
		case rtaSrc:
			src, _ = netip.AddrFromSlice(v)
		}
	})
	if !dst.IsValid() || metric == terminalMetric {
		return true
	}
	// The same key routeKeyFull writes, built in a buffer so a lookup costs no allocation.
	var buf [128]byte
	k := netip.PrefixFrom(dst, dstLen).AppendTo(buf[:0])
	k = append(k, " table "...)
	k = strconv.AppendUint(k, uint64(table), 10)
	k = append(k, " metric "...)
	k = strconv.AppendUint(k, uint64(metric), 10)
	if tos := int(m[3]); tos != 0 {
		k = append(k, " tos "...)
		k = strconv.AppendUint(k, uint64(tos), 10)
	}
	if srcLen := int(m[2]); src.IsValid() && srcLen > 0 {
		k = append(k, " from "...)
		k = netip.PrefixFrom(src, srcLen).AppendTo(k)
	}
	_, ours := set[string(k)]
	return ours
}

// handleRouteMsgs turns what the route socket delivered into events for the watcher: one for each
// that is worth a pass.
func (k *Kernel) handleRouteMsgs(msgs []syscall.NetlinkMessage, send func(state.Change)) {
	for i := range msgs {
		switch msgs[i].Header.Type {
		case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
			d := msgs[i].Data
			// A cached exception isn't a route, and the local table is the kernel's own.
			if len(d) >= 12 && (binary.NativeEndian.Uint32(d[8:12])&unix.RTM_F_CLONED != 0 || d[4] == unix.RT_TABLE_LOCAL) {
				continue
			}
			k.routeEv.anySeq.Add(1)
			if !k.routeEv.worth(d) {
				k.routeEv.dropped.Add(1)
				continue
			}
			k.routeEv.passed.Add(1)
			k.routeEv.seq.Add(1)
			send(state.Change{What: "route"})
		case unix.RTM_NEWRULE, unix.RTM_DELRULE:
			send(state.Change{What: "rule"})
		}
	}
}

// defaultRouteMsg keeps the default routes a router advertisement, a DHCP client or BIRD wrote: the only
// ones learnedDefault can take, so refreshDefaults parses nothing else of a full table.
func defaultRouteMsg(m []byte) bool {
	if len(m) < 12 {
		return true
	}
	if m[1] != 0 {
		return false
	}
	switch m[5] {
	case protoBird, protoRA, protoDHCP:
		return true
	}
	return false
}

// leanKeep says which routes a read for ctx needs, by their raw messages (A-1360). It is nil, the
// whole table, unless ctx is a reconcile pass's that carries the routes it wants. Then it keeps what
// the route event filter would let through for the keys the pass wants and the record holds: every
// route another daemon didn't write (connected routes, Flintwall's, anyone else's static ones, which
// Foreign shows), every default and terminal, and another daemon's route at one of those keys, which
// Plan has to see to refuse to overwrite it. The rest of a full table is BIRD's, a router
// advertisement's or a DHCP client's, and nothing in a pass reads it.
//
// In doubt it reads everything: outside a pass (a commit plans against a desired state no read has
// seen), when the pass carried no routes, and until the first Verify since this daemon started, as
// the event filter lets everything through until then too. It never falls back to reading nothing.
func (s *Routes) leanKeep(ctx context.Context) func(m []byte) bool {
	states, ok := recon.PassDesired(ctx)
	if !ok {
		return nil
	}
	d, ok := states[s.Name()].(*RoutesDesired)
	if !ok || d == nil || s.k.routeEv.managed.Load() == nil {
		return nil
	}
	set := make(map[string]struct{}, len(d.Routes)+8)
	for i := range d.Routes {
		set[d.Routes[i].Key] = struct{}{}
	}
	s.k.read(func(st *record) {
		for k := range st.Routes {
			set[k] = struct{}{}
		}
	})
	return func(m []byte) bool {
		if len(m) >= 12 && m[4] == unix.RT_TABLE_LOCAL {
			return false // the kernel's own, which every read leaves out
		}
		return worthIn(set, m)
	}
}

// recentRead gives the read a Verify took in this pass, if nothing that could change it has happened
// since, for the Foreign and Alerts that follow it. Anything else reads the kernel again.
func (s *Routes) recentRead(ctx context.Context) (*RoutesActual, error) {
	_, lean := recon.PassDesired(ctx)
	if v := s.k.verified.Load(); v.usable(s.k.routeEv.seq.Load(), time.Now(), lean) {
		return v.a, nil
	}
	got, err := s.Actual(ctx)
	if err != nil {
		return nil, err
	}
	return got.(*RoutesActual), nil
}

// verifyRead is Actual for Verify: always from the kernel, and kept for the Foreign and Alerts after it.
func (s *Routes) verifyRead(ctx context.Context) (*RoutesActual, error) {
	seq := s.k.routeEv.seq.Load()
	at := time.Now()
	got, err := s.Actual(ctx)
	if err != nil {
		s.k.verified.Store(nil)
		return nil, err
	}
	a := got.(*RoutesActual)
	s.k.verified.Store(&verifiedRead{a: a, at: at, seq: seq})
	return a, nil
}

// statusKeep says which routes a status read needs, by their raw messages: what leanKeep keeps
// for a pass (everything another daemon didn't write, every default and terminal, and another
// daemon's route at one of the wanted or recorded keys), and any route in a table and destination
// the wanted routes are in, for "a route with a lower metric exists". The rest of a full
// table is BIRD's, a router advertisement's or a DHCP client's, and no status reads it. Nil, the
// whole table, until there is a config or the event filter has a first look.
func (k *Kernel) statusKeep(d *RoutesDesired) func(m []byte) bool {
	if d == nil || k.routeEv.managed.Load() == nil {
		return nil
	}
	set := make(map[string]struct{}, len(d.Routes)+8)
	slots := make(map[slotKey]struct{}, len(d.Routes))
	for i := range d.Routes {
		set[d.Routes[i].Key] = struct{}{}
		slots[slotKey{d.Routes[i].Table, d.Routes[i].Dst}] = struct{}{}
	}
	k.read(func(st *record) {
		for key := range st.Routes {
			set[key] = struct{}{}
		}
	})
	return func(m []byte) bool {
		if len(m) >= 12 && m[4] == unix.RT_TABLE_LOCAL {
			return false
		}
		if worthIn(set, m) {
			return true
		}
		return slotIn(slots, m)
	}
}

// slotIn says whether a route message is for a destination in a table that slots holds.
func slotIn(slots map[slotKey]struct{}, m []byte) bool {
	if len(m) < 12 {
		return true
	}
	fam, dstLen := int(m[0]), int(m[1])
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
	if !dst.IsValid() {
		switch fam {
		case unix.AF_INET:
			dst = netip.IPv4Unspecified()
		case unix.AF_INET6:
			dst = netip.IPv6Unspecified()
		default:
			return true
		}
	}
	_, ok := slots[slotKey{table, netip.PrefixFrom(dst, dstLen)}]
	return ok
}

// statusRoutes is the routes a status reader needs: the wanted and recorded routes and the rest of
// what leanKeep keeps, from a read kept until an event says the routes changed. Every status reader
// shares it, so a listing of N rows costs one dump, and a trigger reading a check's state every second
// costs one while nothing changes.
func (k *Kernel) statusRoutes(links map[string]LinkInfo) ([]KernelRoute, error) {
	d := k.lastRoutes.Load()
	return k.routeReads.fetch(&k.routeEv, statusReadKey{}, d, func() ([]KernelRoute, error) {
		return listRoutesWhere(links, k.statusKeep(d))
	})
}

type statusReadKey struct{}

// viewRoutes is the routes of the route view for one destination, from a read kept until an event
// says the routes changed. Only the destination's family is asked of the kernel, as the other has
// none of it, and when a table is named only that table (A-2821). A read for a destination is kept
// apart from the others.
func (k *Kernel) viewRoutes(links map[string]LinkInfo, q routeViewQuery) ([]KernelRoute, error) {
	return k.routeReads.fetch(&k.routeEv, q, nil, func() ([]KernelRoute, error) {
		return k.readLimited(routeViewReadLimit, func(b *readBudget) ([]KernelRoute, error) {
			return listRoutesFamsTable(links, q.keep(), viewFamilies(q), q.table, b)
		})
	})
}

// statusRoutesNow is statusRoutes for a caller that has no links yet.
func (k *Kernel) statusRoutesNow() ([]KernelRoute, error) {
	links, err := statusKernel.links()
	if err != nil {
		return nil, err
	}
	if statusKernel.routes != nil {
		return statusKernel.routes(links, false)
	}
	return k.statusRoutes(links)
}

// statusActual is the routes actual a status read answers from, made from the shared kept read. A
// table's status counts every route in it, BIRD's too, so it takes the whole table, still kept until
// an event says it changed; any other status takes what leanKeep would.
func (s *Routes) statusActual(whole bool) (*RoutesActual, error) {
	links, err := statusKernel.links()
	if err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	var list []KernelRoute
	if statusKernel.routes != nil {
		list, err = statusKernel.routes(links, whole)
	} else if whole {
		list, err = s.k.routeReads.fetch(&s.k.routeEv, statusWholeKey{}, s.k.lastRoutes.Load(), func() ([]KernelRoute, error) {
			return listRoutesWhere(links, nil)
		})
	} else {
		list, err = s.k.statusRoutes(links)
	}
	if err != nil {
		return nil, err
	}
	return s.actualFromList(links, list, !whole)
}

type statusWholeKey struct{}
