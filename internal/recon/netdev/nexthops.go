package netdev

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Nexthop objects, /routing/nexthop (A-203). Each row is one kernel object by its id: a gateway, an
// interface or a blackhole, or a group of them. Routes name them by id, so a replace here moves
// every route through one at once, with nothing written to the routes.

// The kernel's numbers, from nexthop.h and rtnetlink.h on linux-lts 6.18.
const (
	nhaID             = 1
	nhaGroup          = 2
	nhaGroupType      = 3
	nhaBlackhole      = 4
	nhaOIF            = 5
	nhaGateway        = 6
	nhaFDB            = 11
	nhaResGroup       = 12
	nhaOpFlags        = 14
	nhaGroupStats     = 15
	nhaHWStatsEnable  = 16
	nhaHWStatsUsed    = 17
	nhaResBuckets     = 1
	nhaResIdleTimer   = 2
	nhaResUnbalTimer  = 3
	nhaResUnbalTime   = 4
	nhaGroupStatEntry = 1
	nhaGroupStatID    = 1
	nhaGroupStatPkts  = 2
	nhOpDumpStats     = 1

	nhGroupMpath     = 0
	nhGroupResilient = 1

	rtnhFDead      = 1
	rtnhFLinkdown  = 16
	rtnhFOffload   = 8
	rtnhFTrap      = 64
	rtaNHID        = 30
	clockTicks     = 100 // USER_HZ: the kernel's clock_t, in the resilient timers
	nhScopeForNHID = "nhid:"
)

// NHMember is one member of a group: a nexthop by its id, and its share.
type NHMember struct {
	ID     uint32
	Name   string `json:",omitempty"`
	Weight int
}

// NexthopSpec is one nexthop object as the config wants it.
type NexthopSpec struct {
	RowID     string
	Name      string
	ID        uint32
	Family    int // 4 or 6, or 0 for a group
	Gateway   netip.Addr
	Dev       string
	Onlink    bool
	Blackhole bool
	FDB       bool
	Proto     uint8
	// A group's members, in the config's order, and how it's kept.
	Members    []NHMember
	Resilient  bool
	Buckets    int
	Idle       uint32 // clock ticks
	Unbalanced uint32 // clock ticks
	HWStats    bool
}

func (n *NexthopSpec) isGroup() bool { return len(n.Members) > 0 }

// NexthopsDesired is every nexthop the config wants, single ones first, as groups need them.
type NexthopsDesired struct {
	NHs []NexthopSpec
	// Disabled are rows the config keeps out, by id, so status can say why.
	Disabled map[string]bool
	// Connected are the prefixes the config's addresses will put on their interfaces, which a
	// nexthop's gateway may be in once they're there. A plan counts them, as the addresses go in
	// first; Verify counts only what the kernel has.
	Connected []Connected
}

// KernelNexthop is one nexthop object as the kernel has it.
type KernelNexthop struct {
	ID             uint32
	Family         int
	Scope          uint8
	Proto          uint8
	Flags          uint32
	Gateway        netip.Addr
	Dev            string
	Blackhole      bool
	FDB            bool
	Group          []NHMember
	GroupType      int
	Buckets        int
	Idle           uint32
	Unbalanced     uint32
	UnbalancedTime uint64
	HWStats        bool
	HWUsed         bool
	Packets        map[uint32]uint64
}

// NexthopsActual is the kernel's nexthop objects, what's on record as Flintwall's, and which
// interfaces are up and have carrier, as the kernel only keeps a nexthop on one that has both.
type NexthopsActual struct {
	Kernel map[uint32]KernelNexthop
	Owned  map[uint32]string // id: row id
	// Names are the owning rows' names, by id, as the record has them: none for a nexthop written before they
	// were kept.
	Names map[uint32]string
	Up     map[string]bool
	// Carrier is whether each interface has carrier. The kernel deletes a nexthop whose port loses
	// it, admin state up or not, and refuses to make one there until it's back. An
	// interface that isn't listed is taken to have it.
	Carrier map[string]bool
	// Connected are the prefixes the kernel's addresses put on each interface, which is what makes a
	// gateway on it reachable. The kernel refuses a nexthop whose gateway isn't.
	Connected []Connected
	// Link is the kernel's answer for a gateway no connected prefix holds. Nil asks nothing.
	Link *LinkProbe
}

// LinkProbe asks the kernel whether a gateway is reached on an interface by a route that has no gateway of its own, as
// a static `192.0.2.0/24 dev <port>` is: the kernel takes a nexthop's gateway through one with no address of the box
// behind it (NEXTHOP-ONLINK-ROUTE-1). It is asked only for a gateway no address there holds, and each answer is kept
// for the life of one read, so a pass costs one route get per such nexthop.
type LinkProbe struct {
	// Ask is one route get of the gateway with the interface as its output.
	Ask func(dev string, gw netip.Addr) bool
	// Reads counts the asks made, for the test that a connected prefix holding the gateway costs none.
	Reads int
	seen  map[linkKey]bool
}

type linkKey struct {
	dev string
	gw  netip.Addr
}

func (p *LinkProbe) reaches(dev string, gw netip.Addr) bool {
	if p == nil || p.Ask == nil {
		return false
	}
	k := linkKey{dev, gw}
	if v, ok := p.seen[k]; ok {
		return v
	}
	if p.seen == nil {
		p.seen = map[linkKey]bool{}
	}
	p.Reads++
	v := p.Ask(dev, gw)
	p.seen[k] = v
	return v
}

// gatewayReachable says whether the kernel would take this nexthop's gateway on its interface: in
// a connected prefix there, an IPv6 link-local address, onlink, or reached by a route there with no gateway (link
// says; nil asks nothing). A nexthop with no gateway, or no interface to check it against, has nothing to refuse.
// extra is what the config's addresses will add.
func gatewayReachable(n *NexthopSpec, have, extra []Connected, link *LinkProbe) bool {
	if n.isGroup() || n.Blackhole || n.FDB || n.Dev == "" || !n.Gateway.IsValid() || n.Onlink || isV6LinkLocal(n.Gateway) {
		return true
	}
	for _, set := range [][]Connected{have, extra} {
		for _, c := range set {
			if c.Iface == n.Dev && c.Prefix.Contains(n.Gateway) {
				return true
			}
		}
	}
	return link.reaches(n.Dev, n.Gateway)
}

// noCarrier says whether an interface is admin up with no carrier.
func (a *NexthopsActual) noCarrier(dev string) bool {
	c, ok := a.Carrier[dev]
	return ok && !c
}

// Nexthops reconciles /routing/nexthop.
type Nexthops struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Nexthops) Name() string { return "nexthops" }

// DependsOn implements recon.Subsystem. A gateway has to be reachable from an address, and the
// interface up, before the kernel takes it.
func (s *Nexthops) DependsOn() []string { return []string{"neighbors"} }

// nexthopIDs maps every nexthop row to its kernel id: the one set, or the one allocated.
func nexthopIDs(e *schema.Effective) map[string]uint32 {
	out := map[string]uint32{}
	for _, r := range e.Rows(routing.Nexthop.Path) {
		if v := r.Get("nexthop-id"); !v.IsWord("auto") && !v.IsZero() {
			out[r.ID] = uint32(v.Int())
		} else if n, ok := e.ID(schema.PoolNexthop, r.ID); ok {
			out[r.ID] = n
		}
	}
	return out
}

func ticks(v schema.Value) uint32 {
	d, _ := schema.ParseDuration(v.Str())
	return uint32(d / (time.Second / clockTicks))
}

// Desired implements recon.Subsystem. It's pure.
func (s *Nexthops) Desired(e *schema.Effective) (recon.State, error) {
	d := &NexthopsDesired{Disabled: map[string]bool{}}
	ids := nexthopIDs(e)
	rows := map[string]schema.EffRow{}
	for _, r := range e.Rows(routing.Nexthop.Path) {
		rows[r.ID] = r
	}
	var singles, groups []NexthopSpec
	for _, r := range e.Rows(routing.Nexthop.Path) {
		id, ok := ids[r.ID]
		if !ok {
			continue // a view with no numbers
		}
		if !r.Enabled() {
			d.Disabled[r.ID] = true
			continue
		}
		spec := NexthopSpec{RowID: r.ID, Name: r.Get("name").Str(), ID: id, Proto: protoStatic,
			Onlink: r.Get("onlink").Bool(), Blackhole: r.Get("blackhole").Bool(), FDB: r.Get("fdb").Bool(), Dev: r.Get("interface").Str()}
		if p := r.Get("protocol"); !p.IsWord("static") && !p.IsZero() {
			spec.Proto = uint8(p.Int())
		}
		spec.Gateway, _ = netip.ParseAddr(r.Get("gateway").Str())
		members := r.Get("group").Items()
		if len(members) == 0 {
			spec.Family = 4
			switch {
			case spec.Gateway.IsValid() && spec.Gateway.Is6():
				spec.Family = 6
			case !spec.Gateway.IsValid() && r.Get("family").Str() == "ipv6":
				spec.Family = 6
			}
			singles = append(singles, spec)
			continue
		}
		weights := r.Get("weight").Items()
		for i, m := range members {
			o, ok := rows[m.Str()]
			if !ok || !o.Enabled() {
				continue // a member the config keeps out isn't in the kernel's group either
			}
			mid, ok := ids[m.Str()]
			if !ok {
				continue
			}
			w := 1
			if i < len(weights) {
				w = int(weights[i].Int())
			}
			spec.Members = append(spec.Members, NHMember{ID: mid, Name: o.Get("name").Str(), Weight: w})
		}
		if len(spec.Members) == 0 {
			d.Disabled[r.ID] = true // nothing to send by: routes through it wait
			continue
		}
		spec.Resilient = r.Get("group-type").Str() == "resilient"
		if spec.Resilient {
			spec.Buckets = int(r.Get("buckets").Int())
			spec.Idle, spec.Unbalanced = ticks(r.Get("idle-timer")), ticks(r.Get("unbalanced-timer"))
		}
		spec.HWStats = r.Get("hw-stats").Bool()
		groups = append(groups, spec)
	}
	// An id set by hand knows nothing of the numbers handed out, and the kernel keys an object by it: two
	// rows with one would write one object twice, the second over the first.
	seenID := map[uint32]string{}
	for _, n := range append(slices.Clone(singles), groups...) {
		if other, dup := seenID[n.ID]; dup {
			return nil, fmt.Errorf("nexthops %s and %s both have the number %d. Give the one set by hand another", other, n.Name, n.ID)
		}
		seenID[n.ID] = n.Name
	}
	d.NHs = append(singles, groups...)
	d.Connected = configConnected(e)
	return d, nil
}

// installable says whether the kernel would take a nexthop now: one on an interface needs it up
// with carrier, and a group needs a member that is. It gives the members it can have.
func installable(n *NexthopSpec, a *NexthopsActual, extra []Connected, can map[uint32]bool) ([]NHMember, string) {
	if !n.isGroup() {
		if n.Dev != "" && !a.Up[n.Dev] {
			if _, there := a.Up[n.Dev]; there {
				return nil, "interface-down"
			}
			return nil, "interface-missing"
		}
		if n.Dev != "" && a.noCarrier(n.Dev) {
			return nil, "no-carrier"
		}
		if !gatewayReachable(n, a.Connected, extra, a.Link) {
			return nil, "gateway-unreachable"
		}
		return nil, ""
	}
	var ms []NHMember
	for _, m := range n.Members {
		if can[m.ID] {
			ms = append(ms, m)
		}
	}
	if len(ms) == 0 {
		return nil, "member-missing"
	}
	return ms, ""
}

// nexthopDiffers says what differs between what's wanted and what the kernel has, and whether the
// kernel can only have it by making it again.
func nexthopDiffers(n *NexthopSpec, members []NHMember, k KernelNexthop) (fields []string, remake bool) {
	if n.isGroup() != (len(k.Group) > 0) {
		return []string{"kind"}, true
	}
	if n.FDB != k.FDB {
		return []string{"fdb"}, true
	}
	if n.Proto != k.Proto {
		fields = append(fields, "protocol")
	}
	if !n.isGroup() {
		if n.Family != k.Family {
			return []string{"family"}, true
		}
		if n.Gateway != k.Gateway {
			fields = append(fields, "gateway")
		}
		if n.Dev != k.Dev {
			fields = append(fields, "interface")
		}
		if n.Blackhole != k.Blackhole {
			fields = append(fields, "blackhole")
		}
		if n.Onlink != (k.Flags&flagOnlink != 0) {
			fields = append(fields, "onlink")
		}
		return fields, false
	}
	want := nhGroupMpath
	if n.Resilient {
		want = nhGroupResilient
	}
	if want != k.GroupType {
		return []string{"group-type"}, true
	}
	if n.Resilient && n.Buckets != k.Buckets {
		return []string{"buckets"}, true
	}
	if !slices.EqualFunc(members, k.Group, func(a, b NHMember) bool { return a.ID == b.ID && a.Weight == b.Weight }) {
		fields = append(fields, "group")
	}
	if n.Resilient && (n.Idle != k.Idle || n.Unbalanced != k.Unbalanced) {
		fields = append(fields, "timers")
	}
	if n.HWStats != k.HWStats {
		fields = append(fields, "hw-stats")
	}
	return fields, false
}

type nexthopAction struct {
	Do      string // write, remake, remove, conflict
	Ensure  *NexthopsDesired
	NH      NexthopSpec
	Members []NHMember
	ID      uint32
}

func nhObject(n *NexthopSpec) string {
	return "nexthop " + n.Name + " (" + strconv.FormatUint(uint64(n.ID), 10) + ")"
}

// routesThrough is what goes when a nexthop does: every route through it, which the kernel deletes.
func routesThrough(id uint32) []recon.Ref {
	return []recon.Ref{{Subsystem: "routes", Object: nhScopeForNHID + strconv.FormatUint(uint64(id), 10)}}
}

func routesCanUse(id uint32) []recon.Ref {
	return []recon.Ref{{Subsystem: "routes", Object: newScope + nhScopeForNHID + strconv.FormatUint(uint64(id), 10)}}
}

// configConnected is the prefixes the config's own addresses will put on their interfaces.
func configConnected(e *schema.Effective) []Connected {
	var out []Connected
	for _, a := range ipfam.EffAddresses(e) {
		if !a.Enabled() || WaitsForPool(a) {
			continue
		}
		p, err := netip.ParsePrefix(a.Get("address").Str())
		if err != nil {
			continue
		}
		dev := a.Get("interface").Str()
		if peer, err := netip.ParseAddr(a.Get("network").Str()); err == nil {
			out = append(out, Connected{Prefix: netip.PrefixFrom(peer, peer.BitLen()), Iface: dev})
		} else if !a.Get("noprefixroute").Bool() {
			out = append(out, Connected{Prefix: p.Masked(), Iface: dev})
		}
	}
	return out
}

// Plan implements recon.Subsystem. It's pure. Members go in before the groups they're in, and come
// out after.
func (s *Nexthops) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*NexthopsDesired)
	if actual == nil {
		return []recon.Op{{Kind: "ensure", Object: "nexthops", Impact: schema.Live, Data: nexthopAction{Do: "ensure", Ensure: d}}}
	}
	a := actual.(*NexthopsActual)
	// What sits on a port with no carrier is the kernel's to delete, if a read caught it first.
	a = a.drop(func(dev string) bool { return a.noCarrier(dev) })
	var out, removals []recon.Op
	can := map[uint32]bool{}
	wanted := map[uint32]bool{}
	for i := range d.NHs {
		n := &d.NHs[i]
		wanted[n.ID] = true
		members, why := installable(n, a, d.Connected, can)
		if why != "" {
			continue // Verify and status say so, and the watcher puts it in when it can go
		}
		can[n.ID] = true
		k, there := a.Kernel[n.ID]
		owner, ours := a.Owned[n.ID]
		takeover := there && ours && owner != n.RowID && takesOver(d, a, n, owner)
		if takeover {
			owner = n.RowID
		}
		switch {
		case there && (!ours || owner != n.RowID):
			out = append(out, recon.Op{Kind: "conflict", Object: nhObject(n), Detail: "the kernel has a nexthop with this id that isn't this row's: give this row another nexthop-id, or remove the row that has this one", Impact: schema.Flap, Data: nexthopAction{Do: "conflict", NH: *n}})
		case !there:
			out = append(out, recon.Op{Kind: "create", Object: nhObject(n), Impact: schema.Live, Makes: routesCanUse(n.ID), Data: nexthopAction{Do: "write", NH: *n, Members: members}})
		default:
			fields, remake := nexthopDiffers(n, members, k)
			if len(fields) == 0 {
				if takeover {
					out = append(out, recon.Op{Kind: "handover", Object: nhObject(n), Detail: "takes over the kernel's nexthop from the removed row of its name; routes through it stay", Impact: schema.Live, Data: nexthopAction{Do: "handover", NH: *n}})
				}
				continue
			}
			if remake {
				destroys := routesThrough(n.ID)
				if !n.isGroup() {
					// Deleting it takes it out of every group, and a group it leaves empty goes with the
					// routes through it. Groups come later in the list, so they're planned
					// against the kernel as it will be.
					var emptied []uint32
					a, emptied = a.withoutMember(n.ID)
					for _, g := range emptied {
						destroys = append(destroys, routesThrough(g)...)
					}
				}
				out = append(out, recon.Op{Kind: "recreate", Object: nhObject(n), Detail: strings.Join(fields, ", ") + ", which the kernel can't change in place", Impact: schema.Recreate,
					Destroys: destroys, Makes: routesCanUse(n.ID), Data: nexthopAction{Do: "remake", NH: *n, Members: members}})
				continue
			}
			out = append(out, recon.Op{Kind: "update", Object: nhObject(n), Detail: strings.Join(fields, ", "), Impact: schema.Live, Data: nexthopAction{Do: "write", NH: *n, Members: members}})
		}
	}
	// What's on record and wanted no more: groups first, as a member's going would change them.
	var gone []uint32
	for id := range a.Owned {
		if !wanted[id] {
			gone = append(gone, id)
		}
	}
	sort.Slice(gone, func(i, j int) bool {
		gi, gj := len(a.Kernel[gone[i]].Group) > 0, len(a.Kernel[gone[j]].Group) > 0
		if gi != gj {
			return gi
		}
		return gone[i] < gone[j]
	})
	for _, id := range gone {
		if _, there := a.Kernel[id]; !there {
			removals = append(removals, recon.Op{Kind: "forget", Object: "nexthop " + strconv.FormatUint(uint64(id), 10), Remove: true, Impact: schema.Live, Data: nexthopAction{Do: "forget", ID: id}})
			continue
		}
		removals = append(removals, recon.Op{Kind: "remove", Object: "nexthop " + strconv.FormatUint(uint64(id), 10), Remove: true, Impact: schema.Flap, Destroys: routesThrough(id), Data: nexthopAction{Do: "remove", ID: id}})
	}
	return append(out, removals...)
}

// takesOver says whether a row takes over the kernel's nexthop of its number that the record gives to another
// row (A-5750): the other row is gone from the config, and had the same name. That is one commit that removes a
// nexthop with a number set by hand and adds one of the same name and number, as a restore of another box's
// export or a person who deletes a row and makes it again does. The kernel's object, and every route through
// it, is kept and the record moves; without it the plan was a conflict and the commit was refused. A row of
// another name taking the number stays a conflict, as does a number whose row is still in the config.
//
// Whether the kernel's object is the same nexthop is never taken from the record: the plan compares the new
// row with what the kernel holds (gateway, interface, group members and weights, blackhole, flags), and any
// difference is written to the kernel (replaced in place where it can be, deleted and made again where it
// can't, which takes the routes through it down until they are made again), so no traffic goes by the old
// settings once the commit is through. A nexthop written before names were kept has none on record; it is
// taken over the same way, as the kernel's object is made what the row says whatever it was.
func takesOver(d *NexthopsDesired, a *NexthopsActual, n *NexthopSpec, owner string) bool {
	if n.Name == "" || a.Names[n.ID] != "" && a.Names[n.ID] != n.Name || d.Disabled[owner] {
		return false
	}
	for i := range d.NHs {
		if d.NHs[i].RowID == owner {
			return false
		}
	}
	return true
}

// Without implements recon.Cascader. The kernel deletes a nexthop on an interface that goes down or
// away, and takes it out of every group, so those count as gone.
func (s *Nexthops) Without(actual recon.State, gone []string) recon.State {
	a := actual.(*NexthopsActual)
	up, carrier := maps.Clone(a.Up), maps.Clone(a.Carrier)
	if up == nil {
		up = map[string]bool{}
	}
	if carrier == nil {
		carrier = map[string]bool{}
	}
	dead, flaps := map[string]bool{}, flapScopes(gone)
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, "iface:"); ok {
			dead[name] = true
			if !flaps[name] {
				// A link that only goes down and up for a change is up again after it, with its addresses.
				up[name] = false
			}
		}
		if name, ok := strings.CutPrefix(g, newScope); ok {
			up[name], carrier[name] = true, true
		}
	}
	out := a.drop(func(dev string) bool { return dead[dev] })
	out.Up, out.Carrier = up, carrier
	out.Connected = slices.DeleteFunc(slices.Clone(a.Connected), func(c Connected) bool { return dead[c.Iface] && !flaps[c.Iface] })
	out.Link = a.Link
	return out
}

// withoutMember is the kernel's nexthops as they are once id is deleted: out of every group, and
// a group with no member left gone too, which it returns.
func (a *NexthopsActual) withoutMember(id uint32) (*NexthopsActual, []uint32) {
	out := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: a.Owned, Names: a.Names, Up: a.Up, Carrier: a.Carrier, Connected: a.Connected, Link: a.Link}
	var emptied []uint32
	for gid, k := range a.Kernel {
		if len(k.Group) > 0 {
			k.Group = slices.DeleteFunc(slices.Clone(k.Group), func(m NHMember) bool { return m.ID == id })
			if len(k.Group) == 0 {
				emptied = append(emptied, gid)
				continue
			}
		}
		out.Kernel[gid] = k
	}
	slices.Sort(emptied)
	return out, emptied
}

// drop is the kernel's nexthops less those on an interface gone says has gone, and less each of
// those in every group, with a group left with none gone too, as the kernel has it.
func (a *NexthopsActual) drop(gone func(dev string) bool) *NexthopsActual {
	out := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: a.Owned, Names: a.Names, Up: a.Up, Carrier: a.Carrier, Connected: a.Connected, Link: a.Link}
	removed := map[uint32]bool{}
	for id, k := range a.Kernel {
		if k.Dev != "" && gone(k.Dev) {
			removed[id] = true
		}
	}
	for id, k := range a.Kernel {
		if removed[id] {
			continue
		}
		if len(k.Group) > 0 {
			k.Group = slices.DeleteFunc(slices.Clone(k.Group), func(m NHMember) bool { return removed[m.ID] })
			if len(k.Group) == 0 {
				continue
			}
		}
		out.Kernel[id] = k
	}
	return out
}

// Check implements recon.Subsystem.
func (s *Nexthops) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if a, ok := op.Data.(nexthopAction); ok && a.Do == "conflict" {
			return fmt.Errorf("%s: %s", op.Object, op.Detail)
		}
	}
	return nil
}

// Verify implements recon.Subsystem. A nexthop routes need has to hold, as a route through one that
// isn't there is gone too.
func (s *Nexthops) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "nexthops", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	return verifyNexthops(desired.(*NexthopsDesired), got.(*NexthopsActual))
}

func verifyNexthops(d *NexthopsDesired, a *NexthopsActual) []recon.Drift {
	var out []recon.Drift
	can := map[uint32]bool{}
	for i := range d.NHs {
		n := &d.NHs[i]
		// The kernel is asked about a gateway only for a nexthop it already holds, which proves the gateway is reachable. One
		// it does not hold, whose gateway a route made later in this commit now reaches, is for the next pass to put in:
		// holding the commit to it would revert a commit that added the route.
		seen := a
		if _, held := a.Kernel[n.ID]; !held && a.Link != nil {
			c := *a
			c.Link = nil
			seen = &c
		}
		members, why := installable(n, seen, nil, can)
		if why != "" {
			out = append(out, recon.Drift{Object: nhObject(n), Field: "present", Want: "installed", Got: why})
			continue
		}
		can[n.ID] = true
		k, there := a.Kernel[n.ID]
		if !there {
			out = append(out, recon.Drift{Object: nhObject(n), Field: "present", Want: "installed", Got: "removed-externally", MustHold: true})
			continue
		}
		fields, _ := nexthopDiffers(n, members, k)
		for _, f := range fields {
			want, got := "as configured", "differs"
			switch f {
			case "gateway":
				want, got = n.Gateway.String(), k.Gateway.String()
			case "interface":
				want, got = n.Dev, k.Dev
			}
			out = append(out, recon.Drift{Object: nhObject(n), Field: f, Want: want, Got: got, MustHold: true})
		}
	}
	return out
}

var _ recon.Subsystem = (*Nexthops)(nil)

// connectedFromAddrs is the prefixes the kernel's addresses put on their interfaces: not an IPv6
// address still in duplicate address detection, nor one made with noprefixroute, and a peer address
// as the one host it reaches.
func connectedFromAddrs(addrs map[string]AddrInfo) []Connected {
	var out []Connected
	for _, a := range addrs {
		if a.Flags&(ifaTentative|ifaDadFailed|ifaNoPrefixRoute) != 0 {
			continue
		}
		if a.Peer != "" {
			if p, err := netip.ParseAddr(a.Peer); err == nil {
				out = append(out, Connected{Prefix: netip.PrefixFrom(p, p.BitLen()), Iface: a.Iface})
			}
			continue
		}
		if p, err := netip.ParsePrefix(a.Addr); err == nil {
			out = append(out, Connected{Prefix: p.Masked(), Iface: a.Iface})
		}
	}
	return out
}
