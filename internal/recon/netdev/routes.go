package netdev

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// The kernel's route protocol numbers. Each route has exactly one writer, and this says who.
const (
	protoKernel = 2
	protoBoot   = 3
	protoStatic = 4
	protoRA     = 9
	protoBird   = 12
	protoDHCP   = 16
	// protoPPP is a PPP client's default and underlay routes, which BIRD learns as PPP's.
	protoPPP = 240
	// protoManaged is what Flintwall keeps by itself: terminals, the return path's tables and checks'
	// private paths. BIRD's kernel protocols never learn it (the audit's Wrong 2). Before M11 these
	// were 240, which is still read as Flintwall's own.
	protoManaged = 242
	// protoRule is the protocol on Flintwall's own policy rules, which BIRD doesn't read.
	protoRule      = 240
	protoAddon     = 241
	terminalMetric = uint32(4294967295)
	// managedMetric is what a managed table's default and a check's private route use. Nothing
	// else shares those tables, so all it has to do is not be 0, which IPv6 would change to 1024.
	managedMetric = uint32(1000)
	tableMain     = uint32(254)
	tableLocal    = uint32(255)
	tableDefault  = uint32(253)
	recursionMax  = 8
)

// BirdOrigin tells OSPF from BGP among BIRD's routes, which are all protocol 12, by the metric's
// rank, which the shared model makes unique: 5 is OSPF and 6 is BGP. Anything else BIRD wrote is
// bird, and shown with a warning (the audit's Wrong 3).
func BirdOrigin(metric uint32) string {
	switch metric % 10 {
	case 5:
		return "ospf"
	case 6:
		return "bgp"
	}
	return "bird"
}

// routeKey is the kernel's key:the table, the destination and the metric. Two families can't
// share one, as a prefix says which it is.
func routeKey(table uint32, dst netip.Prefix, metric uint32) string {
	if !dst.IsValid() {
		return fmt.Sprintf("%s table %d metric %d", dst, table, metric)
	}
	// Built by hand: a full table is keyed route by route on every read of the kernel (A-990).
	var buf [96]byte
	b := dst.AppendTo(buf[:0])
	b = append(b, " table "...)
	b = strconv.AppendUint(b, uint64(table), 10)
	b = append(b, " metric "...)
	b = strconv.AppendUint(b, uint64(metric), 10)
	return string(b)
}

// routeKeyFull adds what else the kernel's key holds: an IPv4 route's TOS and an IPv6 route's
// source prefix. Neither is written when unset, so a key on record from before reads the same.
func routeKeyFull(table uint32, dst netip.Prefix, metric uint32, tos int, src netip.Prefix) string {
	k := routeKey(table, dst, metric)
	if tos != 0 {
		k += fmt.Sprintf(" tos %d", tos)
	}
	if src.IsValid() && src.Bits() > 0 {
		k += " from " + src.String()
	}
	return k
}

// The route metrics Flintwall sets, by RTAX number, from rtnetlink.h. MTU and advmss have
// fields of their own, as they did before these.
const (
	rtaxLock       = 1
	rtaxMTU        = 2
	rtaxWindow     = 3
	rtaxRTT        = 4
	rtaxRTTVar     = 5
	rtaxSsthresh   = 6
	rtaxCwnd       = 7
	rtaxAdvMSS     = 8
	rtaxReordering = 9
	rtaxHoplimit   = 10
	rtaxInitCwnd   = 11
	rtaxFeatures   = 12
	rtaxRTOMin     = 13
	rtaxInitRwnd   = 14
	rtaxQuickAck   = 15
	rtaxCCAlgo     = 16
	rtaxFastOpenNC = 17

	rtaxFeatureECN = 1
)

// metricFields are the plain number metrics, the field and its RTAX, and the unit the kernel
// keeps: rtt in eighths of a millisecond and rttvar in quarters, as ip route writes them.
var metricFields = []struct {
	field string
	rtax  int
	scale int64 // per millisecond, for a duration. 0 for a plain number
}{
	{"hoplimit", rtaxHoplimit, 0}, {"window", rtaxWindow, 0}, {"cwnd", rtaxCwnd, 0}, {"initcwnd", rtaxInitCwnd, 0},
	{"initrwnd", rtaxInitRwnd, 0}, {"ssthresh", rtaxSsthresh, 0}, {"reordering", rtaxReordering, 0},
	{"rtt", rtaxRTT, 8}, {"rttvar", rtaxRTTVar, 4}, {"rto-min", rtaxRTOMin, 1},
}

// managedMetric says which metrics a route's comparison covers.
func managedRTAX(rtax int) bool {
	switch rtax {
	case rtaxWindow, rtaxRTT, rtaxRTTVar, rtaxSsthresh, rtaxCwnd, rtaxReordering, rtaxHoplimit, rtaxInitCwnd, rtaxFeatures, rtaxRTOMin, rtaxInitRwnd, rtaxQuickAck, rtaxFastOpenNC:
		return true
	}
	return false
}

// routePrefs are RTA_PREF's values by word: medium is 0.
var routePrefs = map[string]int{"medium": 0, "high": 1, "low": 3}

// HopSpec is one next hop as the config writes it.
type HopSpec struct {
	Addr   netip.Addr
	Dev    string
	Weight int
	// Checks must all be up for this hop to be used, or one of them with AnyCheck.
	Checks   []string
	AnyCheck bool
}

// RouteSpec is one kernel route as the config wants it. Rows with the same key are merged into
// one, with a hop each, as the kernel's key allows only one route.
type RouteSpec struct {
	Key         string
	Table       uint32
	TableName   string
	Dst         netip.Prefix
	Metric      uint32
	Type        string // unicast, blackhole, unreachable, prohibit
	Hops        []HopSpec
	PrefSrc     netip.Addr
	MTU, AdvMSS int
	Onlink      bool
	Scope       int
	TargetScope int
	Proto       uint8
	// What else A-118 added. KernelScope counts only with ScopeSet: otherwise it's auto. Pref is
	// medium, high or low, and IPv6 only. Expires is in seconds. Metrics are by RTAX, in the
	// kernel's units.
	Tos         int
	Src         netip.Prefix
	Pref        string
	Expires     int
	Realm       uint32
	Metrics     map[int]uint32
	Congctl     string
	MTULock     bool
	KernelScope int
	ScopeSet    bool
	// Kind says who wants this: static is a row, and the rest are derived.
	Kind string // static, terminal, return, probe
	Rows []string
	// HopRows names the row each of Hops came from, beside it, for a route merged from several rows, so a
	// row's status can show its own hops in the kernel's one route (A-5390). Status only: nothing that plans,
	// applies or verifies reads it, and it is not on record.
	HopRows []string `json:"-"`
	// Withheld says why the config itself keeps this out of the kernel.
	Withheld string
	// HARole is ha-role on an HA pair: the route is in the kernel only while the box has that role.
	HARole  string `json:",omitempty"`
	Because string
	// NHID is the nexthop object this route sends by, by its id, in place of hops (A-203), and NH
	// its row's name.
	NHID uint32 `json:",omitempty"`
	NH   string `json:",omitempty"`
	// NHChecks are the checks such a route is withdrawn by, as it has no hops to hang them on; so are a
	// blackhole, unreachable or prohibit route's (A-5483), with AnyCheck for check-mode=any.
	NHChecks []string `json:",omitempty"`
	AnyCheck bool     `json:",omitempty"`
	// Dynamic says every row behind it was published by a runtime owner, such as a PPP session's
	// default: it comes and goes with its owner, which puts it back, so one missing at verify
	// doesn't undo the commit. A PPP client restarted by the commit takes its interface, and the
	// route with it, before the new session brings both back.
	Dynamic bool `json:",omitempty"`
	// FlushOnWithdraw is flush-on-withdraw, on the row or on one of its checks (A-753).
	FlushOnWithdraw bool `json:",omitempty"`
	// FlushAll is a yes set by hand: every connection NATed to the interface's addresses, masqueraded
	// too. Without it, only what a source-nat rule translated (A-1302).
	FlushAll bool `json:",omitempty"`
	// KeepAllDown is if-all-checks-down=keep: in, checks or not, while no route to its destination
	// in its table is (A-1310).
	KeepAllDown bool `json:",omitempty"`
}

// Family returns 4 or 6.
func (r *RouteSpec) Family() int {
	if r.Dst.Addr().Is4() {
		return 4
	}
	return 6
}

// Connected is a prefix on an interface, reachable with no gateway.
type Connected struct {
	Prefix netip.Prefix
	Iface  string
}

// RouteWorld is everything outside the config that decides whether a route can be installed. Plan
// sees a projection of what's about to be true. Apply and Verify see the kernel as it is by then.
type RouteWorld struct {
	Links     map[string]bool // whether each interface is up
	Connected []Connected
	Local     map[netip.Addr]bool
	Checks    map[string]string // up or down
	// CheckProves is what each check's state is about (provesKey), so a state about what a check no
	// longer proves isn't taken for what it proves now.
	CheckProves map[string]string
	// HARole is the box's HA role, active or standby, empty off a pair.
	HARole string
	// Nexthops are the nexthop objects the kernel has, by id, which a route through one needs.
	Nexthops map[uint32]bool
}

func (w *RouteWorld) clone() *RouteWorld {
	out := &RouteWorld{Links: map[string]bool{}, Connected: slices.Clone(w.Connected), Local: map[netip.Addr]bool{}, Checks: w.Checks, CheckProves: w.CheckProves, Nexthops: map[uint32]bool{}, HARole: w.HARole}
	for k, v := range w.Links {
		out.Links[k] = v
	}
	for k, v := range w.Nexthops {
		out.Nexthops[k] = v
	}
	for k, v := range w.Local {
		out.Local[k] = v
	}
	return out
}

// FlatHop is one next hop as the kernel takes it: Linux has no recursion, so this is always a
// gateway directly attached to an interface, or just an interface.
type FlatHop struct {
	Gw     netip.Addr
	Dev    string
	Weight int
}

// Resolved says how a route goes in the kernel now, or why it can't.
type Resolved struct {
	Hops   []FlatHop
	Reason string
	Chain  []string
}

// resolver flattens gateways against one set of routes and one view of the world.
type resolver struct {
	byTable map[uint32][]*RouteSpec
	w       *RouteWorld
	// cfg is what the config's addresses would give. Nothing resolves through it, as it may not
	// be true yet. It says why a gateway has no way there, when its interface is the reason.
	cfg []Connected

	// all is the plan's routes, and byKey finds one by its key, built when first asked, so a
	// full apply is not a scan of every route for each op.
	all     []RouteSpec
	keyOnce sync.Once
	byKey   map[string]*RouteSpec
	// keep is the routes kept in with every check of their destination down, and ignoring
	// is set while one of them is being resolved.
	keep     map[string]bool
	ignoring bool
}

// route finds a planned route by key.
func (rs *resolver) route(key string) *RouteSpec {
	rs.keyOnce.Do(func() {
		rs.byKey = make(map[string]*RouteSpec, len(rs.all))
		for i := len(rs.all) - 1; i >= 0; i-- { // the first of a repeated key wins, as a scan does
			rs.byKey[rs.all[i].Key] = &rs.all[i]
		}
	})
	return rs.byKey[key]
}

func newResolver(d *RoutesDesired, w *RouteWorld) *resolver {
	routes := d.Routes
	rs := &resolver{byTable: map[uint32][]*RouteSpec{}, w: w, cfg: d.Connected, all: routes}
	for i := range routes {
		if (routes[i].Kind == "static" || routes[i].Kind == "ppp") && routes[i].Type == "unicast" && routes[i].Withheld == "" {
			rs.byTable[routes[i].Table] = append(rs.byTable[routes[i].Table], &routes[i])
		}
	}
	rs.keepAllDown()
	return rs
}

// keepAllDown finds the routes with if-all-checks-down=keep that a check has taken out while no
// route to the same destination in the same table can be in: those stay, checks or not, so the box
// keeps a way out when the probes' targets fail rather than the links (A-1310).
func (rs *resolver) keepAllDown() {
	some := false
	for i := range rs.all {
		some = some || rs.all[i].KeepAllDown
	}
	if !some {
		return
	}
	dest := func(r *RouteSpec) string {
		return strconv.FormatUint(uint64(r.Table), 10) + " " + r.Dst.String() + " " + strconv.Itoa(r.Tos) + " " + r.Src.String()
	}
	in := map[string]bool{}
	var failed []*RouteSpec
	for i := range rs.all {
		r := &rs.all[i]
		switch res := rs.resolve(r); {
		case res.Reason == "":
			in[dest(r)] = true
		case res.Reason == "check-failed" && r.KeepAllDown:
			failed = append(failed, r)
		}
	}
	for _, r := range failed {
		if !in[dest(r)] {
			if rs.keep == nil {
				rs.keep = map[string]bool{}
			}
			rs.keep[r.Key] = true
		}
	}
}

func (rs *resolver) checksUp(h *HopSpec) bool {
	if rs.ignoring {
		return true
	}
	if h.AnyCheck && len(h.Checks) > 0 {
		for _, c := range h.Checks {
			if rs.w.Checks[c] == "up" {
				return true
			}
		}
		return false
	}
	for _, c := range h.Checks {
		if rs.w.Checks[c] != "up" {
			return false
		}
	}
	return true
}

func (rs *resolver) deviceReason(dev string) string {
	up, ok := rs.w.Links[dev]
	if !ok {
		return "interface-missing"
	}
	if !up {
		return "interface-down"
	}
	return ""
}

// attached reports a gateway the kernel would take on this interface: inside a connected prefix
// there, or a route of this table with this interface as its gateway.
func (rs *resolver) attached(a netip.Addr, dev string, table uint32) bool {
	for _, c := range rs.w.Connected {
		if c.Iface == dev && c.Prefix.Contains(a) {
			return true
		}
	}
	for _, r := range rs.byTable[table] {
		for i := range r.Hops {
			if !r.Hops[i].Addr.IsValid() && r.Hops[i].Dev == dev && r.Dst.Contains(a) {
				return true
			}
		}
	}
	return false
}

// isV6LinkLocal is an fe80::/10 address, which is on whichever link it's named with. IPv4's
// 169.254.0.0/16 is an ordinary prefix to the kernel, and needs a connected route like any other.
func isV6LinkLocal(a netip.Addr) bool { return a.Is6() && a.IsLinkLocalUnicast() }

// resolve flattens one route.
func (rs *resolver) resolve(r *RouteSpec) Resolved {
	was := rs.ignoring
	rs.ignoring = rs.keep[r.Key]
	defer func() { rs.ignoring = was }()
	if r.Withheld != "" {
		return Resolved{Reason: r.Withheld}
	}
	if r.HARole != "" && rs.w.HARole != r.HARole {
		return Resolved{Reason: "held: ha-role " + r.HARole}
	}
	if r.Type != "unicast" {
		// A blackhole, unreachable or prohibit route has no hop to hang its check on: it follows the check
		// as a whole, in while it is up and out while it is down, as the field's help says (A-5483: the check was read, flagged F and ignored).
		if !rs.checksUp(&HopSpec{Checks: r.NHChecks, AnyCheck: r.AnyCheck}) {
			return Resolved{Reason: "check-failed"}
		}
		return Resolved{}
	}
	if r.NHID != 0 {
		// The nexthop object is what sends: there's nothing here to resolve, only whether it's there.
		if !rs.checksUp(&HopSpec{Checks: r.NHChecks}) {
			return Resolved{Reason: "check-failed"}
		}
		if !rs.w.Nexthops[r.NHID] {
			return Resolved{Reason: "nexthop-missing"}
		}
		if r.PrefSrc.IsValid() && !rs.w.Local[r.PrefSrc] {
			return Resolved{Reason: "pref-src-not-local"}
		}
		return Resolved{}
	}
	var out Resolved
	reason := ""
	for i := range r.Hops {
		hop, chain, why := rs.hop(r, &r.Hops[i])
		if why != "" {
			if reason == "" {
				reason = why
			}
			continue
		}
		hop.Weight = r.Hops[i].Weight
		out.Hops = append(out.Hops, hop)
		out.Chain = append(out.Chain, chain...)
	}
	if len(out.Hops) == 0 {
		out.Reason = reason
		return out
	}
	if r.PrefSrc.IsValid() && !rs.w.Local[r.PrefSrc] {
		return Resolved{Reason: "pref-src-not-local"}
	}
	return out
}

func (rs *resolver) hop(r *RouteSpec, h *HopSpec) (FlatHop, []string, string) {
	if !rs.checksUp(h) {
		return FlatHop{}, nil, "check-failed"
	}
	if h.Dev != "" {
		if why := rs.deviceReason(h.Dev); why != "" {
			return FlatHop{}, nil, why
		}
		if !h.Addr.IsValid() {
			return FlatHop{Dev: h.Dev}, nil, ""
		}
		if r.Onlink || isV6LinkLocal(h.Addr) || rs.attached(h.Addr, h.Dev, r.Table) {
			return FlatHop{Gw: h.Addr, Dev: h.Dev}, nil, ""
		}
		return FlatHop{}, nil, "gateway-unresolved"
	}
	return rs.recurse(h.Addr, r.Table, r.TargetScope, map[string]bool{r.Key: true}, 0)
}

// recurse finds what carries a gateway: the longest match among connected prefixes and routes of
// this table at or below the scope allowed, with the lowest distance among equal prefixes. A
// connected prefix wins a tie, as its scope is always the lowest.
func (rs *resolver) recurse(a netip.Addr, table uint32, target int, seen map[string]bool, depth int) (FlatHop, []string, string) {
	if depth >= recursionMax {
		return FlatHop{}, nil, "recursion-limit"
	}
	bestBits, dev := -1, ""
	for _, c := range rs.w.Connected {
		if c.Prefix.Contains(a) && c.Prefix.Bits() > bestBits {
			bestBits, dev = c.Prefix.Bits(), c.Iface
		}
	}
	var cands []*RouteSpec
	for _, r := range rs.byTable[table] {
		if r.Scope <= target && r.Dst.Contains(a) && r.Dst.Bits() > bestBits {
			cands = append(cands, r)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Dst.Bits() != cands[j].Dst.Bits() {
			return cands[i].Dst.Bits() > cands[j].Dst.Bits()
		}
		return cands[i].Metric < cands[j].Metric
	})
	limit := false
	for _, r := range cands {
		if seen[r.Key] {
			limit = true // a loop, which an overrun would be too
			continue
		}
		seen[r.Key] = true
		for i := range r.Hops {
			h := &r.Hops[i]
			if !rs.checksUp(h) {
				continue
			}
			if h.Dev != "" && rs.deviceReason(h.Dev) != "" {
				continue
			}
			if h.Dev != "" && !h.Addr.IsValid() {
				return FlatHop{Gw: a, Dev: h.Dev}, []string{r.Key}, ""
			}
			if h.Dev != "" {
				if r.Onlink || isV6LinkLocal(h.Addr) || rs.attached(h.Addr, h.Dev, r.Table) {
					return FlatHop{Gw: h.Addr, Dev: h.Dev}, []string{r.Key}, ""
				}
				continue
			}
			hop, chain, why := rs.recurse(h.Addr, table, r.TargetScope, seen, depth+1)
			if why == "recursion-limit" {
				limit = true
			}
			if why == "" {
				return hop, append([]string{r.Key}, chain...), ""
			}
		}
		delete(seen, r.Key)
	}
	if dev != "" {
		return FlatHop{Gw: a, Dev: dev}, nil, ""
	}
	if limit {
		return FlatHop{}, nil, "recursion-limit"
	}
	for _, c := range rs.cfg {
		if c.Prefix.Contains(a) {
			if why := rs.deviceReason(c.Iface); why != "" {
				return FlatHop{}, nil, why
			}
		}
	}
	return FlatHop{}, nil, "gateway-unresolved"
}

// TableInfo is one table the config or the return path makes.
type TableInfo struct {
	ID      uint32
	Name    string
	Managed bool
}

// ReturnSpec is one interface whose replies are pinned (D-74). What the firewall needs at M5 is
// here: the mark to set, and the table each family looks in.
type ReturnSpec struct {
	Iface   string
	Mark    uint32 // in the routing mark's field
	Slot    uint32 // in the connection mark's return field, not yet shifted
	Table4  uint32
	Table6  uint32
	Why     string
	Sources []netip.Prefix // sent out this interface whatever the default route says (D-75)
	// Own are the interface's own addresses, configured or published, as host prefixes: what the box
	// sends from one leaves by it, whatever the default route says (A-785).
	Own []netip.Prefix
	// Delegated are the prefixes this interface's DHCPv6 client holds by delegation now: the
	// provider's, which belong to this WAN as its routed prefixes do (A-1751).
	Delegated []netip.Prefix
	// Translated is what NAT, netmap and NPTv6 rules gated to this interface alone translate to, less
	// what BGP announces: its way out's own addresses, as an NPTv6 outside prefix is (A-1751).
	Translated []netip.Prefix
	// unpinned says a family's replies follow the routing table, as its row says routes (A-5216): IPv4's, then
	// IPv6's. The zero value pins both, as before the split.
	unpinned [2]bool
}

// Pins says replies of a family (4 or 6) go back by this interface.
func (r ReturnSpec) Pins(fam int) bool { return !r.unpinned[fam/6] }

// Families are the families this interface pins.
func (r ReturnSpec) Families() []int {
	var out []int
	for _, fam := range []int{4, 6} {
		if r.Pins(fam) {
			out = append(out, fam)
		}
	}
	return out
}

// RoutesDesired is what the config wants of the routing tables.
type RoutesDesired struct {
	Routes []RouteSpec
	// DropBoot takes away every route the boot wrote for the management port (protocol 243) that nothing
	// here wants: management-from=config (A-5133).
	DropBoot bool `json:",omitempty"`
	Tables   []TableInfo
	// What the addresses in the config will give, for planning a route in the same commit as
	// the address that makes it possible.
	Connected []Connected
	Local     []netip.Addr
	// CheckStart is the state each check starts in, for planning on one that isn't running yet.
	CheckStart map[string]string
	// CheckProves is what each check proves as this config has it (provesKey): a state the
	// manager has about something else counts for nothing, and CheckStart stands.
	CheckProves map[string]string
	Return      []ReturnSpec
	// NATKeep is what flush-on-withdraw never flushes for: BGP-announced blocks and routed prefixes,
	// whose NAT addresses fail over as they are (A-753).
	NATKeep []netip.Prefix
	// SNATTo is what source-nat rules translate to, which the default flush is for (A-1302).
	SNATTo []addrRange
	// WayOut, Routed and Announced are what a failover ends flows by, both ways (A-1751): the NAT,
	// netmap and NPTv6 rules gated to a way out, each interface's routed prefixes, and the
	// BGP-announced blocks, valid by every WAN.
	WayOut    []wayOutRule
	Routed    map[string][]netip.Prefix
	Announced []netip.Prefix
}

func (d *RoutesDesired) route(key string) *RouteSpec {
	for i := range d.Routes {
		if d.Routes[i].Key == key {
			return &d.Routes[i]
		}
	}
	return nil
}

// tableIDs maps each configured table to its number: the one written, or the one allocated.
func tableIDs(e *schema.Effective) (map[string]uint32, []TableInfo, error) {
	ids := map[string]uint32{"main": tableMain, "local": tableLocal, "default": tableDefault}
	var infos []TableInfo
	seen := map[uint32]string{}
	for _, r := range e.Rows(routing.Table.Path) {
		var id uint32
		if v := r.Get("table-id"); v.IsWord("auto") || v.IsZero() {
			n, ok := e.ID(schema.PoolTable, r.ID)
			if !ok {
				continue // a view with no numbers: nothing compiles from this
			}
			id = n
		} else {
			id = uint32(v.Int())
		}
		name := r.Get("name").Str()
		if other, dup := seen[id]; dup {
			return nil, nil, fmt.Errorf("tables %s and %s both have the number %d", other, name, id)
		}
		seen[id] = name
		ids[r.ID] = id
		infos = append(infos, TableInfo{ID: id, Name: name})
	}
	return ids, infos, nil
}

func tableNameOf(e *schema.Effective, ref string) string {
	if r, ok := e.Row(routing.Table.Path, ref); ok {
		return r.Get("name").Str()
	}
	return ref
}

// Routes reconciles /routing/table, /ip/route and /ipv6/route: every route Flintwall wants in the kernel,
// including the ones nobody asked for by name, which say so.
type Routes struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Routes) Name() string { return "routes" }

// DependsOn implements recon.Subsystem. A route needs its addresses, for a connected gateway and
// for pref-src, and a check's state to be known.
func (s *Routes) DependsOn() []string { return []string{"neighbors", "checks", "nexthops"} }

func enabledRowsWithDefaults(e *schema.Effective) (rows []schema.EffRow) {
	for _, r := range ipfam.EffRoutes(e) {
		if r.Enabled() {
			rows = append(rows, r)
		}
	}
	return rows
}

// implicitCheck names the probe check-gateway makes for one gateway of one row.
func implicitCheck(rowID, gateway string) string { return "gw:" + rowID + ":" + gateway }

// Desired implements recon.Subsystem. It's pure: it reads the config, and what Prepare left.
func (s *Routes) Desired(e *schema.Effective) (recon.State, error) {
	d := &RoutesDesired{}
	ids, infos, err := tableIDs(e)
	if err != nil {
		return nil, err
	}
	d.Tables = infos
	withheld := map[string]string{}
	for _, t := range e.Rows(routing.Table.Path) {
		if !t.Enabled() {
			withheld[t.ID] = "disabled"
		} else if !t.Get("fib").Bool() {
			withheld[t.ID] = "filtered"
		}
	}
	merged := map[string]int{}
	nhIDs := nexthopIDs(e)
	for _, r := range enabledRowsWithDefaults(e) {
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil {
			return nil, fmt.Errorf("route row %s: %w", r.ID, err)
		}
		ref := r.Get("routing-table").Str()
		table, ok := ids[ref]
		if !ok {
			continue // a view with no numbers
		}
		// A PPP client's routes are its own origin, rank 1 and protocol 240, so BIRD learns them as
		// PPP's and a static route at the same distance wins a tie, as the shared model has it.
		proto, kind, rank := uint8(protoStatic), "static", uint32(0)
		if strings.HasPrefix(r.ID, "ppp-") {
			proto, kind, rank = protoPPP, "ppp", 1
		}
		metric := uint32(r.Get("distance").Int())*1000 + rank
		tos := int(r.Get("tos").Int())
		from, _ := netip.ParsePrefix(r.Get("src-address").Str())
		key := routeKeyFull(table, dst, metric, tos, from)
		at, seen := merged[key]
		if !seen {
			ps := r.Get("pref-src").Str()
			src, _ := netip.ParseAddr(ps)
			held := withheld[ref]
			if held == "" && strings.Contains(ps, "@") {
				// <interface>@<pool> with no address from the pool now: the dynamic layer puts the
				// address in once there is one (A-106).
				held = "pref-src-waiting-for-pool"
			}
			spec := RouteSpec{Key: key, Table: table, TableName: tableNameOf(e, ref), Dst: dst, Metric: metric,
				Type: r.Get("type").Str(), PrefSrc: src, MTU: int(r.Get("mtu").Int()), AdvMSS: int(r.Get("advmss").Int()),
				Onlink: r.Get("onlink").Bool(), Scope: int(r.Get("scope").Int()), TargetScope: int(r.Get("target-scope").Int()),
				Proto: proto, Kind: kind, Withheld: held, Tos: tos, Src: from, Dynamic: r.Owner != ""}
			routeExtras(&spec, r)
			if role := r.Get("ha-role").Str(); role != "any" && role != "" && haEnabled(e) {
				spec.HARole = role
			}
			d.Routes = append(d.Routes, spec)
			at = len(d.Routes) - 1
			merged[key] = at
		}
		spec := &d.Routes[at]
		spec.Rows = append(spec.Rows, r.ID)
		if r.Owner == "" {
			spec.Dynamic = false
		}
		if r.Get("if-all-checks-down").IsWord("keep") {
			spec.KeepAllDown = true
		}
		if on, all := flushOnWithdraw(e, r); on {
			spec.FlushAll = spec.FlushAll || all
			spec.FlushOnWithdraw = true
		}
		if ref := r.Get("nexthop-group").Str(); ref != "" {
			// Sent by a nexthop object, by its id: what it sends by is the object's (A-203).
			nh, ok := e.Row(routing.Nexthop.Path, ref)
			id, numbered := nhIDs[ref]
			spec.NHID, spec.NH = id, nh.Get("name").Str()
			if !ok || !numbered || !nh.Enabled() {
				spec.Withheld = "nexthop-disabled"
			}
			if c := r.Get("check").Str(); c != "" {
				spec.NHChecks = append(spec.NHChecks, c)
			}
			continue
		}
		if spec.Type != "unicast" {
			// No gateway to probe: the route itself follows the check (A-5483).
			if c := r.Get("check").Str(); c != "" {
				spec.NHChecks = append(spec.NHChecks, c)
				spec.AnyCheck = spec.AnyCheck || r.Get("check-mode").Str() == "any"
			}
			continue
		}
		weights := r.Get("weight").Items()
		for i, it := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(it.Str())
			hop := HopSpec{Addr: a, Dev: dev, Weight: 1, AnyCheck: r.Get("check-mode").Str() == "any"}
			if i < len(weights) {
				hop.Weight = int(weights[i].Int())
			}
			if c := r.Get("check").Str(); c != "" {
				hop.Checks = append(hop.Checks, c)
			}
			// Only a gateway with an address has anything to probe, and an interface beside one in a list
			// stays in on its own terms.
			if r.Get("check-gateway").IsWord("icmp") && a.IsValid() {
				hop.Checks = append(hop.Checks, implicitCheck(r.ID, it.Str()))
			}
			spec.Hops = append(spec.Hops, hop)
			spec.HopRows = append(spec.HopRows, r.ID)
		}
	}
	for _, a := range ipfam.EffAddresses(e) {
		if !a.Enabled() || WaitsForPool(a) {
			continue
		}
		p, err := netip.ParsePrefix(a.Get("address").Str())
		if err != nil {
			continue
		}
		dev := a.Get("interface").Str()
		d.Local = append(d.Local, p.Addr())
		if peer, err := netip.ParseAddr(a.Get("network").Str()); err == nil {
			d.Connected = append(d.Connected, Connected{Prefix: netip.PrefixFrom(peer, peer.BitLen()), Iface: dev})
		} else if !a.Get("noprefixroute").Bool() {
			d.Connected = append(d.Connected, Connected{Prefix: p.Masked(), Iface: dev})
		}
	}
	d.CheckStart = map[string]string{}
	for _, c := range e.Rows(routing.Check.Path) {
		d.CheckStart[c.ID] = c.Get("initial-state").Str()
	}
	if cd, err := (&Checks{}).Desired(e); err == nil {
		d.CheckProves = map[string]string{}
		for id, sp := range cd.(ChecksDesired).Specs {
			d.CheckProves[id] = sp.provesKey()
		}
	}
	for i := range d.Routes {
		for _, h := range d.Routes[i].Hops {
			for _, c := range h.Checks {
				if _, ok := d.CheckStart[c]; !ok {
					d.CheckStart[c] = "down" // check-gateway's own, which has to answer first
				}
			}
		}
	}
	s.addTerminals(d, e, ids, withheld)
	addNetworkBlackholes(d, e, ids)
	s.addProbePaths(d, e)
	d.Return = s.k.ReturnSpecs(e)
	s.addReturnTables(d, e)
	s.addUnderlayTables(d, e)
	// The management port's boot defaults: kept with management-from=boot, taken away with config (A-5133).
	if rec, have, config := s.k.bootRecord(e); config {
		d.DropBoot = true
	} else if have {
		d.Routes = append(d.Routes, bootRouteSpecs(rec)...)
	}
	d.NATKeep = natKeep(e)
	d.SNATTo = snatTo(e)
	d.WayOut, d.Routed = wayOutRules(e), routedPrefixes(e)
	for p := range Announced(e) {
		d.Announced = append(d.Announced, p)
	}
	slices.SortFunc(d.Announced, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	// An id set by hand knows nothing of the numbers handed out. Two things in one table would have
	// a managed default inside someone's kill switch, so this is refused, here if nowhere earlier.
	seen := map[uint32]string{}
	for _, t := range d.Tables {
		if other, dup := seen[t.ID]; dup {
			return nil, fmt.Errorf("tables %s and %s both have the number %d. Give the one set by hand another", other, t.Name, t.ID)
		}
		seen[t.ID] = t.Name
	}
	sort.SliceStable(d.Routes, func(i, j int) bool { return routeRank(&d.Routes[i]) < routeRank(&d.Routes[j]) })
	return d, nil
}

// routeExtras reads the route settings A-118 added into a spec.
func routeExtras(s *RouteSpec, r schema.EffRow) {
	s.Pref = r.Get("route-pref").Str()
	if s.Dst.Addr().Is4() {
		s.Pref = "" // IPv4 has none
	}
	if v := r.Get("expires"); !v.IsZero() {
		s.Expires = int(millis(v) / 1000)
	}
	if v := r.Get("realm").Str(); v != "" {
		a, b, both := strings.Cut(v, "/")
		x, _ := strconv.ParseUint(a, 10, 16)
		if both {
			y, _ := strconv.ParseUint(b, 10, 16)
			s.Realm = uint32(x)<<16 | uint32(y)
		} else {
			s.Realm = uint32(x)
		}
	}
	for _, m := range metricFields {
		v := r.Get(m.field)
		if v.IsZero() {
			continue
		}
		if s.Metrics == nil {
			s.Metrics = map[int]uint32{}
		}
		if m.scale > 0 {
			s.Metrics[m.rtax] = uint32(millis(v) * m.scale)
		} else {
			s.Metrics[m.rtax] = uint32(v.Int())
		}
	}
	for _, b := range []struct {
		field string
		rtax  int
		val   uint32
	}{{"quickack", rtaxQuickAck, 1}, {"fastopen-no-cookie", rtaxFastOpenNC, 1}, {"ecn", rtaxFeatures, rtaxFeatureECN}} {
		if v := r.Get(b.field); !v.IsZero() {
			if s.Metrics == nil {
				s.Metrics = map[int]uint32{}
			}
			if v.Bool() {
				s.Metrics[b.rtax] = b.val
			} else {
				s.Metrics[b.rtax] = 0
			}
		}
	}
	s.Congctl = r.Get("congctl").Str()
	s.MTULock = r.Get("mtu-lock").Bool()
	if v := r.Get("kernel-scope"); !v.IsZero() && !v.IsWord("auto") {
		s.ScopeSet = true
		switch v.Str() {
		case "global":
			s.KernelScope = scopeGlobal
		case "site":
			s.KernelScope = scopeSite
		case "link":
			s.KernelScope = scopeLink
		case "host":
			s.KernelScope = scopeHost
		default:
			s.KernelScope = int(v.Int())
		}
	}
}

// routeRank orders what goes in: terminals first, as a table is never open, then routes with no
// gateway, which others' gateways can depend on.
func routeRank(r *RouteSpec) int {
	switch {
	case r.Metric == terminalMetric:
		return 0
	case r.Type != "unicast":
		return 1
	}
	for i := range r.Hops {
		if r.Hops[i].Addr.IsValid() {
			return 3
		}
	}
	return 2
}

func familyRoutes(fam string) []netip.Prefix {
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	switch fam {
	case "ipv4":
		return []netip.Prefix{v4}
	case "ipv6":
		return []netip.Prefix{v6}
	}
	return []netip.Prefix{v4, v6}
}

// networkBlackholeDistance is a network-blackhole route's distance: the last resort for the block,
// so anything more specific, an interface's or a static route's, wins, and an address in the block
// that nothing uses is dropped by the box rather than sent back out the default route (A-365).
const networkBlackholeDistance = 254

// addNetworkBlackholes installs a blackhole for each network prefix of a peer with
// network-blackhole=yes, which BIRD learns and the peer announces.
func addNetworkBlackholes(d *RoutesDesired, e *schema.Effective, ids map[string]uint32) {
	have := map[string]bool{}
	for i := range d.Routes {
		have[d.Routes[i].Key] = true
	}
	for _, p := range e.Rows(routing.BGPPeerPath) {
		if !p.Enabled() {
			continue
		}
		row, _ := e.Config.Row(routing.BGPPeerPath, p.ID)
		if v, _ := routing.PeerValue(e.Registry, e.Config, row, "network-blackhole"); !v.Bool() {
			continue
		}
		ref := "main"
		if t, _ := routing.PeerValue(e.Registry, e.Config, row, "routing-table"); t.Str() != "" {
			ref = t.Str()
		} else if in, ok := routing.PeerInstance(e.Config, row); ok && in.Get("routing-table").Str() != "" {
			ref = in.Get("routing-table").Str()
		}
		table, ok := ids[ref]
		if !ok {
			continue
		}
		nets, _ := routing.PeerValue(e.Registry, e.Config, row, "network")
		for _, n := range nets.Items() {
			dst, err := netip.ParsePrefix(n.Str())
			if err != nil {
				continue
			}
			metric := uint32(networkBlackholeDistance) * 1000
			key := routeKeyFull(table, dst.Masked(), metric, 0, netip.Prefix{})
			if have[key] {
				continue
			}
			have[key] = true
			d.Routes = append(d.Routes, RouteSpec{Key: key, Table: table, TableName: tableNameOf(e, ref), Dst: dst.Masked(), Metric: metric,
				Type: "blackhole", Proto: protoStatic, Kind: "network-blackhole", Rows: []string{p.ID},
				Because: "network-blackhole on BGP peer " + p.Get("name").Str()})
		}
	}
}

// addTerminals puts in each table's last route. A table a lookup-only rule uses always has one,
// or a miss would continue to main (R-10).
func (s *Routes) addTerminals(d *RoutesDesired, e *schema.Effective, ids map[string]uint32, withheld map[string]string) {
	needed := map[string]bool{}
	for _, r := range e.Rows(routing.Rule.Path) {
		if r.Enabled() && r.Get("action").IsWord("lookup-only-in-table") {
			needed[r.Get("table").Str()] = true
		}
	}
	for _, t := range e.Rows(routing.Table.Path) {
		kind := t.Get("terminal").Str()
		if kind == "auto" {
			kind = "none"
			if needed[t.ID] {
				kind = "blackhole"
			}
		}
		table, ok := ids[t.ID]
		if !ok || kind == "none" || withheld[t.ID] != "" {
			continue
		}
		for _, dst := range familyRoutes(t.Get("terminal-family").Str()) {
			d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, dst, terminalMetric), Table: table, TableName: t.Get("name").Str(), Dst: dst,
				Metric: terminalMetric, Type: kind, Proto: protoManaged, Kind: "terminal", Rows: []string{t.ID},
				Because: "table " + t.Get("name").Str() + "'s terminal route"})
		}
	}
}

// addProbePaths gives each check with a gateway its private route: a host route to its target, in
// a table of its own, so the probe's path never depends on the route it controls.
func (s *Routes) addProbePaths(d *RoutesDesired, e *schema.Effective) {
	for _, c := range e.Rows(routing.Check.Path) {
		if !c.Enabled() {
			continue
		}
		gw, err := netip.ParseAddr(c.Get("gateway").Str())
		// current-router with no router heard yet is the same: a path that leads nowhere (A-3729).
		waiting := c.Get("gateway").IsWord("dhcp") || c.Get("gateway").IsWord(routing.CheckCurrentRouter)
		if err != nil && !waiting {
			continue
		}
		targets := routing.CheckTargetAddrs(c.Get("target"))
		if len(targets) == 0 {
			continue
		}
		table, ok := e.ID(schema.PoolTable, c.ID)
		if !ok {
			continue
		}
		name := c.Get("name").Str()
		d.Tables = append(d.Tables, TableInfo{ID: table, Name: "check-" + name, Managed: true})
		// A host route for each target, in the check's own table: two checks of the same target each
		// have theirs, by their own gateway (A-5174).
		for _, target := range targets {
			dst := netip.PrefixFrom(target, target.BitLen())
			if waiting {
				// gateway=dhcp with no lease to give the router yet (A-1749): the private path is there and
				// leads nowhere, so the probes fail and the check is down, rather than going by main and
				// the route it controls.
				d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, dst, managedMetric), Table: table, TableName: "check " + name, Dst: dst, Metric: managedMetric,
					Type: "unreachable", Proto: protoManaged, Kind: "probe", Rows: []string{c.ID}, Because: "check " + name + "'s private path, waiting for a DHCP lease's router"})
				continue
			}
			// A target that is the gateway itself (target=current-router) is on the link: the route is by the
			// device alone, as the kernel takes no route to a host by that host.
			hop := HopSpec{Addr: gw, Dev: c.Get("source-interface").Str(), Weight: 1}
			if gw == target {
				hop.Addr = netip.Addr{}
			}
			d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, dst, managedMetric), Table: table, TableName: "check " + name, Dst: dst, Metric: managedMetric,
				Type: "unicast", Hops: []HopSpec{hop}, TargetScope: 10, Scope: 30,
				Proto: protoManaged, Kind: "probe", Rows: []string{c.ID}, Because: "check " + name + "'s private path"})
		}
	}
}

// addReturnTables gives each pinned interface its tables: its default route, and a terminal
// blackhole, so a dead WAN fails closed rather than leaking out of another one (D-74).
func (s *Routes) addReturnTables(d *RoutesDesired, e *schema.Effective) {
	for _, ret := range d.Return {
		for _, fam := range ret.Families() {
			table, dst := ret.Table4, netip.MustParsePrefix("0.0.0.0/0")
			if fam == 6 {
				table, dst = ret.Table6, netip.MustParsePrefix("::/0")
			}
			name := returnTableName(ret.Iface, fam)
			d.Tables = append(d.Tables, TableInfo{ID: table, Name: name, Managed: true})
			d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, dst, terminalMetric), Table: table, TableName: name, Dst: dst, Metric: terminalMetric,
				Type: "blackhole", Proto: protoManaged, Kind: "terminal", Because: ret.Why})
			// What's on this interface's own subnets, in its table too. A reply to a host there goes
			// straight to it. And with the oif rule sending lookups for this interface here, the kernel
			// checks an IPv6 gateway against this table, and only a connected route will do.
			for _, c := range d.Connected {
				if c.Iface != ret.Iface || familyInt(c.Prefix.Addr()) != fam {
					continue
				}
				// A PPP session's interface goes with the session, its subnets with it.
				d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, c.Prefix, managedMetric), Table: table, TableName: name, Dst: c.Prefix, Metric: managedMetric,
					Type: "unicast", Hops: []HopSpec{{Dev: c.Iface, Weight: 1}}, TargetScope: 10, Scope: 30, Proto: protoManaged, Kind: "return", Because: ret.Why,
					Dynamic: s.k.elsewhere(c.Iface)})
			}
			if hop, ok := s.k.returnHop(e, ret.Iface, fam); ok {
				// A hop from a PPP session's row, or one the kernel learned, comes and goes with them:
				// a commit that restarts the session mustn't be undone by its return route going too.
				d.Routes = append(d.Routes, RouteSpec{Key: routeKey(table, dst, managedMetric), Table: table, TableName: name, Dst: dst, Metric: managedMetric,
					Type: "unicast", Hops: []HopSpec{hop.HopSpec}, Onlink: hop.Onlink, TargetScope: 10, Scope: 30, Proto: protoManaged, Kind: "return", Because: ret.Why,
					Dynamic: hop.Dynamic || s.k.elsewhere(ret.Iface)})
			}
		}
	}
}

func returnTableName(iface string, fam int) string {
	return routing.ManagedPrefix + iface + "-ipv" + strconv.Itoa(fam)
}

// routeAction is one route op's payload.
type routeAction struct {
	Do   string // ensure, create, update, adopt, withdraw, remove, forget, conflict, names
	Key  string
	D    *RoutesDesired
	Lost bool // it was on record and had gone: a terminal's loss raises an alarm
	// Flush is the interfaces a withdrawn route went by, whose own addresses' NATed connections end
	// with it, with flush-on-withdraw (A-753).
	Flush       []string
	FlushFamily int
	// FlushAll flushes masqueraded connections too; otherwise only what D.SNATTo covers (A-1302).
	FlushAll bool
	// Sels are the flows a withdrawal, or a default coming back, ends by way out (A-1751).
	Sels []flowSel
}

// KernelHop is one next hop as the kernel has it.
type KernelHop struct {
	Gw     netip.Addr
	Dev    string
	Weight int
	Flags  int
}

// KernelRoute is one route as the kernel has it.
type KernelRoute struct {
	Key         string
	Table       uint32
	Dst         netip.Prefix
	Metric      uint32
	Type        string
	Proto       uint8
	Hops        []KernelHop
	PrefSrc     netip.Addr
	MTU, AdvMSS int
	Scope       int
	Flags       int
	Tos         int
	Src         netip.Prefix
	Pref        int // RTA_PREF, -1 with none
	ExpiresLeft int // seconds, 0 for a route that doesn't expire
	Realm       uint32
	Metrics     map[int]uint32
	Congctl     string
	Locks       uint32
	NHID        uint32 // RTA_NH_ID: the nexthop object it's through, if any
}

// PeerEndpoint is a peer's address as the kernel has it now, on a tunnel with no mark to keep it out.
type PeerEndpoint struct {
	Tunnel string
	Addr   netip.Addr
}

// RoutesActual is what the kernel holds, and what's on record.
type RoutesActual struct {
	Routes map[string]KernelRoute
	// Dups are the routes whose key another route in Routes already holds: an IPv6 route is keyed by table,
	// destination and metric, and the kernel keeps one for each interface (two fe80::/64, one per link). The
	// reconcile reads only the first; the kernel view lists them all (N4).
	Dups  []KernelRoute
	World *RouteWorld
	Owned map[string]bool
	// Seen are the routes this daemon has seen in the kernel, or written, since it started (A-5492). A route
	// missing from the kernel that is not among them has not been in since the start: putting it in is the
	// box's start-up following what it waited for, not something undone by hand. Nil is not known, and every
	// missing route is taken as drift, as before.
	Seen  map[string]bool
	// LinkFlushed are the routes whose flush for a lost link has run, and whose link has not come back since
	// (A-5584): the flush is once for the loss, not once for each pass while it lasts.
	LinkFlushed map[string]bool
	Names       string // what the table names file holds
	// Endpoints is where each WireGuard peer is now, for the runtime half of the loop check.
	Endpoints []PeerEndpoint
	// Lean says Routes holds only what a reconcile pass needs (A-1360): every route but those another
	// daemon wrote (BIRD, a router advertisement, a DHCP client) that are neither a default, a
	// terminal, nor at a key the pass wants or the record holds. Unset, it is the whole table.
	Lean bool
}

// Without implements recon.Cascader. Routes go with their interface, in the kernel's own time, so
// Plan has to remake them in the same pass. An interface about to appear can be planned on.
func (s *Routes) Without(actual recon.State, gone []string) recon.State {
	a := actual.(*RoutesActual)
	out := *a
	out.World = a.World.clone()
	dead, flaps := map[string]bool{}, flapScopes(gone)
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, "iface:"); ok {
			dead[name] = true
			if !flaps[name] {
				// A link that only goes down and up for a change is up again after it, with its addresses and
				// their prefixes: only the routes through it go.
				delete(out.World.Links, name)
			}
		}
	}
	deadNH := map[uint32]bool{}
	for _, g := range gone {
		if id, ok := strings.CutPrefix(g, nhScopeForNHID); ok {
			n, _ := strconv.ParseUint(id, 10, 32)
			deadNH[uint32(n)] = true
			delete(out.World.Nexthops, uint32(n))
		}
	}
	for _, g := range gone {
		name, ok := strings.CutPrefix(g, newScope)
		if !ok {
			continue
		}
		if id, nh := strings.CutPrefix(name, nhScopeForNHID); nh {
			n, _ := strconv.ParseUint(id, 10, 32)
			out.World.Nexthops[uint32(n)] = true
			continue
		}
		out.World.Links[name] = true
	}
	out.World.Connected = slices.DeleteFunc(out.World.Connected, func(c Connected) bool { return dead[c.Iface] && !flaps[c.Iface] })
	out.Routes = make(map[string]KernelRoute, len(a.Routes))
	for k, r := range a.Routes {
		keep := !deadNH[r.NHID] || r.NHID == 0
		for _, h := range r.Hops {
			if dead[h.Dev] {
				keep = false
			}
		}
		if keep {
			out.Routes[k] = r
		}
	}
	return &out
}

// project adds what the addresses in this commit will give, once they're on.
func project(w *RouteWorld, d *RoutesDesired) *RouteWorld {
	out := w.clone()
	out.Checks = map[string]string{}
	for k, v := range d.CheckStart {
		out.Checks[k] = v
	}
	for k, v := range w.Checks {
		// A state about what the check no longer proves, as in the commit that changes its target,
		// is no state: initial-state stands until the check knows.
		if want, ok := d.CheckProves[k]; ok && w.CheckProves != nil && !keysCarry(w.CheckProves[k], want) {
			continue
		}
		if v == "" || v == "unknown" {
			continue
		}
		out.Checks[k] = v
	}
	for _, c := range d.Connected {
		if _, ok := out.Links[c.Iface]; ok {
			out.Connected = append(out.Connected, c)
		}
	}
	for _, a := range d.Local {
		out.Local[a] = true
	}
	return out
}

// reapplyConflicts says a route at the row's key is not Flintwall's and differs from the row's, which a
// commit leaves alone and so does reapply. A route that is on record, absent, or the same is not.
func reapplyConflicts(spec *RouteSpec, res *Resolved, a *RoutesActual) bool {
	cur, there := a.Routes[spec.Key]
	return there && !a.Owned[spec.Key] && len(sameRoute(spec, res, &cur)) != 0
}

// sameRoute compares what's wanted with what the kernel reports.
func sameRoute(d *RouteSpec, res *Resolved, got *KernelRoute) []string {
	var out []string
	if d.NHID != 0 || got.NHID != 0 {
		// Through a nexthop object, the kernel reports the route's type and hops from the object, as
		// blackhole for a blackhole one, so what's compared is which object, and the rest of the route.
		if d.NHID != got.NHID {
			out = append(out, "nexthop-group")
		}
		if d.Proto != got.Proto {
			out = append(out, "protocol")
		}
		if d.PrefSrc != got.PrefSrc {
			out = append(out, "pref-src")
		}
		if d.MTU != got.MTU {
			out = append(out, "mtu")
		}
		if d.AdvMSS != got.AdvMSS {
			out = append(out, "advmss")
		}
		return append(out, sameExtras(d, got)...)
	}
	if d.Type != got.Type {
		out = append(out, "type")
	}
	if d.Proto != got.Proto {
		out = append(out, "protocol")
	}
	if d.PrefSrc != got.PrefSrc {
		out = append(out, "pref-src")
	}
	if d.MTU != got.MTU {
		out = append(out, "mtu")
	}
	if d.AdvMSS != got.AdvMSS {
		out = append(out, "advmss")
	}
	out = append(out, sameExtras(d, got)...)
	if d.Type != "unicast" {
		return out
	}
	if d.Dst.Addr().Is4() {
		want := scopeLink
		for _, h := range res.Hops {
			if h.Gw.IsValid() {
				want = scopeGlobal
			}
		}
		if d.ScopeSet {
			want = d.KernelScope
		}
		if got.Scope != want {
			out = append(out, "kernel-scope")
		}
	}
	if len(res.Hops) != len(got.Hops) {
		return append(out, "gateway")
	}
	for _, h := range res.Hops {
		found := false
		for _, g := range got.Hops {
			if h.Gw == g.Gw && h.Dev == g.Dev {
				found = true
				if h.Weight != g.Weight && len(res.Hops) > 1 {
					out = append(out, "weight")
				}
				if h.Gw.IsValid() && d.Onlink != (g.Flags&flagOnlink != 0) {
					out = append(out, "onlink")
				}
			}
		}
		if !found {
			return append(out, "gateway")
		}
	}
	return out
}

// sameExtras compares A-118's route settings. The key's own parts, TOS and the source prefix,
// can't differ on a route found by its key.
func sameExtras(d *RouteSpec, got *KernelRoute) []string {
	var out []string
	if d.Dst.Addr().Is6() {
		want := routePrefs[orWord(d.Pref, "medium")]
		if got.Pref >= 0 && got.Pref != want {
			out = append(out, "route-pref")
		}
	}
	// The kernel counts an expiry down, so what holds is that there is one, and no longer than asked.
	if (d.Expires > 0) != (got.ExpiresLeft > 0) || got.ExpiresLeft > d.Expires {
		out = append(out, "expires")
	}
	if d.Realm != got.Realm {
		out = append(out, "realm")
	}
	for rtax := 1; rtax <= rtaxFastOpenNC; rtax++ {
		if managedRTAX(rtax) && d.Metrics[rtax] != got.Metrics[rtax] {
			out = append(out, "metrics")
			break
		}
	}
	if d.Congctl != got.Congctl {
		out = append(out, "congctl")
	}
	if d.MTULock != (got.Locks&(1<<rtaxMTU) != 0) {
		out = append(out, "mtu-lock")
	}
	return out
}

// linkLostDevs are the interfaces a route went by whose link has gone, for the flush that follows the loss
// (A-5584), or none. Two ways it goes: the interface is administratively down, so the kernel took its routes
// with it and the route is missing, the interface found from what the route says (its own, or the configured
// prefix its gateway is in); or the carrier is gone, so the kernel keeps the route and marks every hop dead, which
// is all it does. A route a check has withdrawn is the check's, and a route that is only waiting for its address
// is not a lost link.
func linkLostDevs(rs *resolver, r *RouteSpec, res *Resolved, got *KernelRoute, there bool) []string {
	var devs []string
	add := func(d string) {
		if d != "" && !slices.Contains(devs, d) {
			devs = append(devs, d)
		}
	}
	if there {
		if res.Reason != "" || got.Type != "unicast" || len(got.Hops) == 0 {
			return nil
		}
		for _, h := range got.Hops {
			if h.Flags&(flagLinkdown|flagDead) == 0 {
				return nil
			}
			add(h.Dev)
		}
		sort.Strings(devs)
		return devs
	}
	for i := range r.Hops {
		h := &r.Hops[i]
		dev := h.Dev
		if dev == "" && h.Addr.IsValid() {
			bits := -1
			for _, c := range rs.cfg {
				if c.Prefix.Contains(h.Addr) && c.Prefix.Bits() > bits {
					bits, dev = c.Prefix.Bits(), c.Iface
				}
			}
		}
		if up, ok := rs.w.Links[dev]; ok && !up {
			add(dev)
		}
	}
	sort.Strings(devs)
	return devs
}

// flagOnlink is RTNH_F_ONLINK.
const flagOnlink = 4

// flagLinkdown is RTNH_F_LINKDOWN, and flagDead is RTNH_F_DEAD.
const (
	flagDead     = 1
	flagLinkdown = 16
)

// tablesFile is what the names file should hold, so ip route prints names, from the config.
func tablesFile(d *RoutesDesired) string {
	infos := slices.Clone(d.Tables)
	sort.Slice(infos, func(i, j int) bool { return infos[i].ID < infos[j].ID })
	var b strings.Builder
	b.WriteString("# Written by flintwalld.\n")
	for _, t := range infos {
		fmt.Fprintf(&b, "%d\t%s\n", t.ID, t.Name)
	}
	return b.String()
}

// Plan implements recon.Subsystem. It's pure.
func (s *Routes) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*RoutesDesired)
	if actual == nil {
		out := make([]recon.Op, 0, len(d.Routes)+1)
		for i := range d.Routes {
			r := &d.Routes[i]
			out = append(out, recon.Op{Kind: "ensure", Object: r.Key, Scope: routeScope(r), Impact: schema.Live, Because: r.Because, Data: routeAction{Do: "ensure", Key: r.Key, D: d}})
		}
		out = append(out, recon.Op{Kind: "ensure", Object: "routes nothing wants", Remove: true, Impact: schema.Live, Data: routeAction{Do: "sweep", D: d}})
		return append(out, recon.Op{Kind: "ensure", Object: "table names", Impact: schema.Live, Data: routeAction{Do: "names", D: d}})
	}
	a := actual.(*RoutesActual)
	w := project(a.World, d)
	rs := newResolver(d, w)
	var forward, reverse []recon.Op
	wanted := map[string]bool{}
	for i := range d.Routes {
		r := &d.Routes[i]
		wanted[r.Key] = true
		res := rs.resolve(r)
		got, there := a.Routes[r.Key]
		owned := a.Owned[r.Key]
		// A route whose link has gone, with nothing to withdraw it: its flush is asked for here, once (A-5584).
		if r.FlushOnWithdraw && owned && !a.LinkFlushed[r.Key] && res.Reason != "check-failed" {
			if devs := linkLostDevs(rs, r, &res, &got, there); len(devs) > 0 {
				act := routeAction{Do: "linkflush", Key: r.Key, D: d, Flush: devs, FlushFamily: r.Family(), FlushAll: r.FlushAll}
				detail := "its link is down"
				if r.Dst.Bits() == 0 {
					act.Sels = withdrawSels(devs, r.Family(), d.WayOut, d.Routed, d.Announced)
				}
				if act.FlushAll {
					detail += ", flushing what's NATed to " + strings.Join(devs, ", ") + "'s own addresses"
				} else {
					detail += ", flushing what's source-NATed to " + strings.Join(devs, ", ") + "'s own addresses"
				}
				reverse = append(reverse, recon.Op{Kind: "flush", Object: r.Key, Scope: routeScope(r), Detail: detail, Remove: true, Independent: true, Impact: schema.Live, Because: r.Because, Data: act})
			}
		}
		if res.Reason != "" {
			if there && owned {
				act := routeAction{Do: "withdraw", Key: r.Key, D: d}
				detail := res.Reason
				if res.Reason == "check-failed" && r.FlushOnWithdraw {
					act.Flush, act.FlushFamily, act.FlushAll = flushDevices(&got), r.Family(), r.FlushAll
					if r.Dst.Bits() == 0 {
						act.Sels = withdrawSels(act.Flush, r.Family(), d.WayOut, d.Routed, d.Announced)
						if len(act.Sels) > 0 {
							detail += ", ending the flows translated on its way out"
						}
					}
					if len(act.Flush) > 0 {
						if act.FlushAll {
							detail += ", flushing what's NATed to " + strings.Join(act.Flush, ", ") + "'s own addresses"
						} else {
							detail += ", flushing what's source-NATed to " + strings.Join(act.Flush, ", ") + "'s own addresses"
						}
					}
				}
				// Nothing makes way for a withdrawal, so it runs even when something before it failed.
				op := recon.Op{Kind: "withdraw", Object: r.Key, Scope: routeScope(r), Detail: detail, Remove: true, Independent: true, Impact: schema.Flap, Because: r.Because, Data: act}
				if res.Reason == "check-failed" {
					op.Follows = "its check is down" // the plan following the check, not drift (A-5405)
				}
				reverse = append(reverse, op)
			}
			continue
		}
		if !there {
			act := routeAction{Do: "create", Key: r.Key, D: d, Lost: owned}
			detail := ""
			// A default coming back, in main: the flows on another way out that would now leave by this
			// one end, so they take its translation (A-1751).
			if r.FlushOnWithdraw && r.Dst.Bits() == 0 && r.Table == tableMain && r.Type == "unicast" {
				var devs []string
				for _, h := range res.Hops {
					if h.Dev != "" && !slices.Contains(devs, h.Dev) {
						devs = append(devs, h.Dev)
					}
				}
				if act.Sels = returnSels(devs, r.Family(), d.WayOut, d.Routed, d.Announced); len(act.Sels) > 0 {
					detail = "ending the flows on other ways out that would now leave by " + strings.Join(devs, ", ")
				}
			}
			op := recon.Op{Kind: "create", Object: r.Key, Scope: routeScope(r), Detail: detail, Impact: schema.Live, Because: r.Because, Data: act}
			switch {
			case !owned && checkGated(r):
				// A route its check held out, and lets in now: the plan following the check, not drift (A-5405).
				op.Follows = "its check is up"
			case a.Seen != nil && !a.Seen[r.Key]:
				// Not in the kernel since the core started: after a reboot the kernel starts empty, and a route
				// that waited at the boot's restore (its link or address not up yet) goes in at a pass after it.
				// That is the start, not drift, as the web service's first start is (A-5492).
				// A route seen since, and gone, is still drift.
				op.Follows = "its first install since the core started"
			}
			forward = append(forward, op)
			continue
		}
		why := sameRoute(r, &res, &got)
		if r.Kind == kindBoot && len(why) != 0 {
			continue // the boot's, as it wrote it: nothing here changes it (A-5133)
		}
		switch {
		case len(why) == 0 && owned:
		case len(why) == 0:
			forward = append(forward, recon.Op{Kind: "adopt", Object: r.Key, Scope: routeScope(r), Detail: "already in the kernel as asked", Impact: schema.Live, Data: routeAction{Do: "adopt", Key: r.Key, D: d}})
		case owned:
			op := recon.Op{Kind: "update", Object: r.Key, Scope: routeScope(r), Detail: strings.Join(why, ", "), Impact: schema.Live, Because: r.Because, Data: routeAction{Do: "update", Key: r.Key, D: d}}
			if checkMoved(rs, r, &got) {
				// A hop a check holds, moving as its check now says (A-5405).
				op.Follows = "a check of one of its next hops changed state"
			}
			forward = append(forward, op)
		default:
			forward = append(forward, recon.Op{Kind: "conflict", Object: r.Key, Scope: routeScope(r), Detail: "the kernel has a route with this destination and metric that isn't Flintwall's", Impact: schema.Live, Data: routeAction{Do: "conflict", Key: r.Key}})
		}
	}
	keys := make([]string, 0, len(a.Owned))
	for k := range a.Owned {
		if !wanted[k] {
			keys = append(keys, k)
		}
	}
	// The boot's management defaults, whoever's, once the config keeps the port (A-5133). After what the
	// config wants is in: forward ops run before reverse ones, so the new default is there first.
	if d.DropBoot {
		for k, r := range a.Routes {
			if r.Proto == protoBootMgmt && !wanted[k] && !a.Owned[k] {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, there := a.Routes[k]; there {
			reverse = append(reverse, recon.Op{Kind: "remove", Object: k, Remove: true, Impact: schema.Flap, Data: routeAction{Do: "remove", Key: k, D: d}})
		} else {
			reverse = append(reverse, recon.Op{Kind: "forget", Object: k, Remove: true, Impact: schema.Live, Data: routeAction{Do: "forget", Key: k}})
		}
	}
	out := forward
	if want := tablesFile(d); want != a.Names {
		out = append(out, recon.Op{Kind: "update", Object: "table names", Impact: schema.Live, Data: routeAction{Do: "names", D: d}})
	}
	return append(out, reverse...)
}

func routeScope(r *RouteSpec) string {
	for i := range r.Hops {
		if r.Hops[i].Dev != "" {
			return scope(r.Hops[i].Dev)
		}
	}
	return ""
}

// Check implements recon.Subsystem. There's no daemon to ask.
func (s *Routes) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem. A route that can't be in the kernel just now, for a reason
// that's no fault of the commit, is reported and doesn't undo it. One that could be, and isn't
// there, does. So does a missing terminal, whatever the reason: it's what fails closed.
func (s *Routes) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	a, err := s.verifyRead(ctx)
	if err != nil {
		return []recon.Drift{{Object: "routes", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	d := desired.(*RoutesDesired)
	s.k.lastRoutes.Store(d)
	// What a route event is worth a pass for follows what's wanted and on record now (A-990).
	s.k.routeEv.setManaged(d.Routes, a.Owned)
	return verifyRoutes(d, a)
}

func verifyRoutes(d *RoutesDesired, a *RoutesActual) []recon.Drift {
	rs := newResolver(d, a.World)
	var out []recon.Drift
	for i := range d.Routes {
		r := &d.Routes[i]
		res := rs.resolve(r)
		got, there := a.Routes[r.Key]
		if res.Reason != "" {
			dr := recon.Drift{Object: r.Key, Field: "present", Want: "installed", Got: res.Reason}
			if res.Reason == "check-failed" {
				// Out because its check is down: the state the check gives, which the plan follows, not a
				// difference from what was asked (A-5427). Still in the report; logged at info.
				dr.Follows = "its check is down"
			}
			out = append(out, dr)
			continue
		}
		if !there {
			// Only what's on record, or a terminal. A route that came to be installable after the plan
			// was made, as a check coming up can, isn't this commit's failure: the next pass has it.
			dr := recon.Drift{Object: r.Key, Field: "present", Want: "installed", Got: "removed-externally", MustHold: (a.Owned[r.Key] && !r.Dynamic && !lostWithLastIPv4(r, a.World)) || r.Metric == terminalMetric}
			if !dr.MustHold && !a.Owned[r.Key] && checkGated(r) {
				// Held out at the apply by a check that has come up since: nothing removed it, and the next pass
				// puts it in (A-5401).
				dr.Got, dr.Follows = "not in yet: its check came up after the apply", checkMovedWords
			}
			out = append(out, dr)
			continue
		}
		if r.Kind == kindBoot {
			continue // the boot's: never compared, never a commit's failure (A-5133)
		}
		why := sameRoute(r, &res, &got)
		if len(why) != 0 && checkMoved(rs, r, &got) {
			// The kernel's route is one this route has with its checks as they were at the apply: a check changed
			// state since, and the next pass moves the route. Not the commit's failure (A-5400).
			out = append(out, recon.Drift{Object: r.Key, Field: "next-hops", Want: "as its checks say now", Got: "as they said at the apply", Follows: checkMovedWords})
			continue
		}
		for _, f := range why {
			out = append(out, recon.Drift{Object: r.Key, Field: f, Want: "as configured", Got: "differs", MustHold: true})
		}
	}
	return out
}

// checkMovedWords is what a route that follows a check which changed state during a commit says in the log.
const checkMovedWords = "a check changed state during the apply, and the route follows it"

// checkGated says every way the route has is held by a check: nothing but a check keeps it out of the kernel, or
// lets it in.
func checkGated(r *RouteSpec) bool {
	if r.NHID != 0 || r.Type != "unicast" {
		return len(r.NHChecks) > 0
	}
	if len(r.Hops) == 0 {
		return false
	}
	for i := range r.Hops {
		if len(r.Hops[i].Checks) == 0 {
			return false
		}
	}
	return true
}

// checkMoved says the kernel's route differs from what is wanted now only in next hops a check holds: it is the route
// with some of those hops in or out, as their checks were when the route was written, and every hop no check holds
// is there, and nothing else is (A-5400). Several rows that share one kernel route (a configured default with a check
// beside a lease's default at the same distance) are one route with a hop each, and a check that comes up between the
// apply and the read-back would otherwise read as a wrong gateway and undo the commit. Anything else that differs (a
// gateway no row names, a missing hop no check holds, a weight, a setting) still does.
func checkMoved(rs *resolver, r *RouteSpec, got *KernelRoute) bool {
	if r.NHID != 0 || got.NHID != 0 || r.Type != "unicast" || len(got.Hops) == 0 {
		return false
	}
	was := rs.ignoring
	defer func() { rs.ignoring = was }()
	var required, allowed []FlatHop
	gated := false
	for i := range r.Hops {
		h := &r.Hops[i]
		held := len(h.Checks) > 0 && !rs.keep[r.Key]
		gated = gated || held
		rs.ignoring = rs.keep[r.Key]
		if fh, _, why := rs.hop(r, h); why == "" && !held {
			fh.Weight = h.Weight
			required = append(required, fh)
		}
		rs.ignoring = true
		if fh, _, why := rs.hop(r, h); why == "" {
			fh.Weight = h.Weight
			allowed = append(allowed, fh)
		}
	}
	if !gated {
		return false
	}
	same := func(a FlatHop, g KernelHop) bool { return a.Gw == g.Gw && a.Dev == g.Dev }
	alt := Resolved{}
	for _, g := range got.Hops {
		i := slices.IndexFunc(allowed, func(a FlatHop) bool { return same(a, g) })
		if i < 0 {
			return false // a hop no row of this route names
		}
		alt.Hops = append(alt.Hops, allowed[i])
	}
	for _, q := range required {
		if !slices.ContainsFunc(got.Hops, func(g KernelHop) bool { return same(q, g) }) {
			return false // a hop no check holds is missing
		}
	}
	return len(sameRoute(r, &alt, got)) == 0
}

// ownedProto reports a protocol only Flintwall writes, or that's nobody else's to be shown as
// foreign. Routes from the kernel, router advertisements, DHCP and BIRD have their own writers.
func ownedProto(p uint8) bool {
	switch p {
	case protoKernel, protoRA, protoDHCP, protoBird, 1 /* redirect */ :
		return false
	}
	return true
}

// Foreign implements recon.ForeignReporter: routes nobody here made are shown, and left alone.
func (s *Routes) Foreign(ctx context.Context, desired recon.State) []recon.Drift {
	a, err := s.recentRead(ctx)
	if err != nil {
		return []recon.Drift{{Object: "routes", Field: "read", Want: "readable", Got: err.Error()}}
	}
	var out []recon.Drift
	for k, r := range a.Routes {
		if a.Owned[k] || !ownedProto(r.Proto) || r.Table == tableLocal {
			continue
		}
		out = append(out, recon.Drift{Object: "route " + k, Field: "present", Want: "not in the config", Got: "present, protocol " + strconv.Itoa(int(r.Proto))})
	}
	return out
}

// Alerts implements recon.Alerter. A terminal that went missing was what kept a table closed, so
// that's said out loud even once it's back (R-10). A hostname endpoint or a roam landing inside a
// route through its own tunnel is said too: nothing failed, and no commit would see it.
func (s *Routes) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(*RoutesDesired)
	if !ok {
		return nil
	}
	a, err := s.recentRead(ctx)
	if err != nil {
		// Not being able to look doesn't mean it's over: the same alerts stand.
		s.k.routeMu.Lock()
		defer s.k.routeMu.Unlock()
		return s.k.lastAlerts
	}
	var out []recon.Alert
	for i := range d.Routes {
		r := &d.Routes[i]
		if r.Metric != terminalMetric {
			continue
		}
		if _, there := a.Routes[r.Key]; !there {
			out = append(out, recon.Alert{Kind: "terminal:" + r.Key, Detail: "table " + r.TableName + " has lost its terminal route, so a lookup can fall through"})
		}
	}
	now := s.k.now()
	s.k.routeMu.Lock()
	for key, at := range s.k.terminalLost {
		if now.Sub(at) > terminalAlarmHold {
			delete(s.k.terminalLost, key)
			continue
		}
		out = append(out, recon.Alert{Kind: "terminal:" + key, Detail: "this terminal route went missing at " + at.UTC().Format(time.RFC3339) + ", and was put back. Until then a lookup could fall through"})
	}
	s.k.routeMu.Unlock()
	out = append(out, s.k.endpointLoopAlerts(d, a)...)
	// A flush after a withdrawal that failed or ran out is said until a later one for the route does
	// its job (A-1215): it runs after the commit, so no commit's result says it.
	wantedKeys := map[string]bool{}
	for i := range d.Routes {
		wantedKeys[d.Routes[i].Key] = true
	}
	s.k.flushQ.retain(wantedKeys, flushFailedHold)
	for key, f := range s.k.flushQ.failed() {
		out = append(out, recon.Alert{Kind: "flush-failed:" + key, Detail: "ending the connections NATed to the address of route " + key + "'s interface after it was withdrawn: " + f.String()})
	}
	// A route kept in with every check of its destination down is said out loud: it goes by a path
	// nothing has proved.
	if a.World != nil {
		for key := range newResolver(d, a.World).keep {
			out = append(out, recon.Alert{Kind: "all-checks-down:" + key, Detail: "every check of route " + key + " is down, and it is kept in by if-all-checks-down=keep"})
		}
	}
	out = append(out, s.k.ra.listenAlerts()...)
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	s.k.routeMu.Lock()
	s.k.lastAlerts = out
	s.k.routeMu.Unlock()
	return out
}

// terminalAlarmHold is how long the alarm for a terminal that went and came back stays up. It
// isn't a fault any more by then, but someone should get a chance to see it.
const terminalAlarmHold = 10 * time.Minute

// endpointLoopAlerts is the runtime half of the routing loop check: the commit can't know what a
// hostname will resolve to, or where a peer will roam (T-WG-1).
func (k *Kernel) endpointLoopAlerts(d *RoutesDesired, a *RoutesActual) []recon.Alert {
	var out []recon.Alert
	for _, p := range a.Endpoints {
		var best *RouteSpec
		for i := range d.Routes {
			r := &d.Routes[i]
			if r.Table == tableMain && (r.Kind == "static" || r.Kind == "ppp") && r.Type == "unicast" && r.Dst.Contains(p.Addr) {
				if best == nil || r.Dst.Bits() > best.Dst.Bits() || r.Dst.Bits() == best.Dst.Bits() && r.Metric < best.Metric {
					best = r
				}
			}
		}
		if best == nil {
			continue
		}
		for _, h := range best.Hops {
			if h.Dev == p.Tunnel {
				if _, there := a.Routes[best.Key]; there {
					out = append(out, recon.Alert{Kind: "wireguard-loop:" + p.Tunnel + ":" + p.Addr.String(),
						Detail: "a peer of " + p.Tunnel + " is at " + p.Addr.String() + ", inside the route " + best.Dst.String() + " through that tunnel, so its encrypted packets go back into it. The route stays as configured"})
				}
			}
		}
	}
	return out
}

// lostWithLastIPv4 says an IPv4 route went with its interface's last IPv4 address: the kernel
// deletes every IPv4 route through an interface when that goes, as when an addon's published tunnel
// address is withdrawn (it's disabled, or clear-managed), or a commit removes the address. That's
// the kernel's doing, not the commit's failure: the drift is reported and the next pass puts the
// route back, where it fails closed meanwhile, as the tunnel's table holds its terminal (A-788).
func lostWithLastIPv4(r *RouteSpec, w *RouteWorld) bool {
	if r.Family() != 4 || w == nil {
		return false
	}
	devs := 0
	for _, h := range r.Hops {
		if h.Dev == "" {
			continue
		}
		devs++
		for _, c := range w.Connected {
			if c.Iface == h.Dev && c.Prefix.Addr().Is4() {
				return false
			}
		}
	}
	return devs > 0
}

// routeOwner is what produced a route row, in words (A-5440): what published it, or static for a row of
// the configuration. It was the row's own id, which a reader can't place and which only repeats the row.
func routeOwner(row schema.EffRow) string {
	if row.Owner != "" {
		return row.Owner
	}
	return "static"
}
