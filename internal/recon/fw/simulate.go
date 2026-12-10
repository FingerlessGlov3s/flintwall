package fw

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/compile/nft/nftwalk"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Packet is what the simulator is asked about: the first packet of a new connection.
type Packet struct {
	Src, Dst netip.Addr
	Proto    string
	SPort    int
	DPort    int
	ICMP     string
	In, Out  string
	Mark     uint32
	// TTL is its TTL or hop limit, 0 for not given.
	TTL int
}

// Lookup is how the simulator asks about things that aren't in config.
type Lookup struct {
	Route func(dst, src netip.Addr, mark uint32, in string) (string, netip.Addr, error)
	Alias func(name string, a netip.Addr) AliasAnswer
	Local func(a netip.Addr) bool
	// RouteType is the type of the route to an address, as fib's type reads it ("" when unknown).
	RouteType func(a netip.Addr, mark uint32, in string) string
	// ServicePorts is what an owner set for a dynamic service's row.
	ServicePorts func(name string) ([]string, bool)
	// IfAddr is an interface's address of a family, for masquerade and redirect. Nil, or nothing
	// there, and the simulator says it doesn't know the address.
	IfAddr func(dev string, v6 bool) (netip.Addr, bool)
	// State is an alias's state, as the compiler is given it. Nil reads it from Alias.
	State func(name string) nft.AliasState
}

// AliasAnswer is what's known of an address in an alias.
type AliasAnswer struct {
	Match, Unavailable, Partial, Disabled bool
	// HostsOnly says all it lacks is hostnames with no answer, so a deny does what the rule's
	// unresolved-hostname says (A-2100). Match is then what it has without them.
	HostsOnly bool
	// Unresolved are its hostnames with no answer and none kept.
	Unresolved []string
}

// Simulation is the answer.
type Simulation struct {
	NATBefore string   `json:"dst-nat-rule,omitempty"`
	NewDst    string   `json:"translated-dst,omitempty"`
	Route     string   `json:"route,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	FromZone  string   `json:"from-zone"`
	ToZone    string   `json:"to-zone"`
	Pair      string   `json:"pair"`
	Tracking  string   `json:"tracking"`
	Checked   []string `json:"rows-checked"`
	Rule      string   `json:"rule"`
	Verdict   string   `json:"verdict"`
	// MayMatch are lines ahead of the answer that depend on something a described packet doesn't
	// have, each with what that is.
	MayMatch []string `json:"may-match,omitempty"`
	// Unresolved says, for each row looked at that names an alias with a hostname with no answer, which
	// way the row went for it (A-2100).
	Unresolved []string `json:"unresolved-hostnames,omitempty"`
	NATAfter   string   `json:"src-nat-rule,omitempty"`
	NewSrc     string   `json:"translated-src,omitempty"`
	Note       string   `json:"note,omitempty"`
	// Path is each base chain the packet went through, in the kernel's order, and how it left it.
	Path []string `json:"path,omitempty"`
	// MayLetIn says one of MayMatch could let the packet through, which a deny can't: the listener
	// view counts only those (A-1354).
	MayLetIn bool `json:"-"`
}

// Compiled is a table as the compiler made it, for the simulator to walk, with what the control plane
// loads into the sets it fills.
type Compiled struct {
	Out      *nft.Output
	Contents map[string][]nft.Range
	once     sync.Once
	tbl      *nftwalk.Table
	lits     tableLiterals
	err      error
}

func (t *Compiled) table() (*nftwalk.Table, error) {
	t.once.Do(func() { t.tbl, t.err = nftwalk.Load(t.Out) })
	return t.tbl, t.err
}

var simRegistry = sync.OnceValues(all.Registry)

// simEffective is a config as the compiler takes it, with numbers for what has none yet: a candidate
// before its allocation, or the lockout check's configs. They're only for the simulation, and only
// where a number is a label (a zone's, a mark's, a companion's), never a real port.
func simEffective(reg *schema.Registry, c *schema.Config, ids map[schema.PoolName]map[string]uint32) *schema.Effective {
	out := map[schema.PoolName]map[string]uint32{}
	for p, m := range ids {
		out[p] = maps2(m)
	}
	need := (*Firewall)(nil).IDsNeeded(c)
	for _, z := range c.Rows(fwschema.ZonePath) {
		need[schema.PoolZone] = append(need[schema.PoolZone], z.ID)
	}
	for pool, owners := range need {
		m := out[pool]
		if m == nil {
			m = map[string]uint32{}
			out[pool] = m
		}
		used := map[uint32]bool{0: true}
		if pool == schema.PoolZone {
			used[fwschema.SelfZone] = true
		}
		for _, n := range m {
			used[n] = true
		}
		next := uint32(1)
		for _, o := range owners {
			if _, ok := m[o]; ok {
				continue
			}
			for used[next] {
				next++
			}
			m[o] = next
			used[next] = true
		}
	}
	return &schema.Effective{Registry: reg, Config: c, IDs: out}
}

func maps2(m map[string]uint32) map[string]uint32 {
	out := make(map[string]uint32, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// aliasState is an alias's state, from a Lookup.
func (lk Lookup) aliasState(name string) nft.AliasState {
	if lk.State != nil {
		return lk.State(name)
	}
	if lk.Alias == nil {
		return nft.AliasState{}
	}
	a := lk.Alias(name, netip.Addr{})
	return nft.AliasState{Disabled: a.Disabled, Unavailable: a.Unavailable, Partial: a.Partial, HostsOnly: a.HostsOnly, Unresolved: a.Unresolved}
}

// CompileConfig compiles a config for the simulator, with only what the Lookup knows of the box: no
// return path pins, offload, stale prefixes or addons. The box's own simulation compiles through
// Firewall.Compile, with all of them.
func CompileConfig(c *schema.Config, lk Lookup, extra ...func(*nft.Input)) (*Compiled, error) {
	reg, err := simRegistry()
	if err != nil {
		return nil, err
	}
	// A companion's pair is found by a route lookup, the Lookup's where it has one, as Compile does.
	configRoute := fwschema.ConfigRoute(c)
	route := func(a netip.Addr) string {
		if lk.Route != nil {
			if dev, _, err := lk.Route(a, netip.Addr{}, 0, ""); err == nil && dev != "" {
				return dev
			}
		}
		return configRoute(a)
	}
	in := nft.Input{E: simEffective(reg, c, nil), Alias: lk.aliasState, ServicePorts: lk.ServicePorts, Route: route}
	for _, f := range extra {
		f(&in)
	}
	out, err := nft.Compile(in)
	if err != nil {
		return nil, err
	}
	return &Compiled{Out: out}, nil
}

// Evaluate compiles a config and walks a packet through it, the way the kernel would (A-2263).
func Evaluate(c *schema.Config, p Packet, lk Lookup) (*Simulation, error) {
	t, err := CompileConfig(c, lk)
	if err != nil {
		return nil, err
	}
	return EvaluateTable(c, t, p, lk)
}

// EvaluateTable walks a packet through a compiled table. c is the config it was compiled from, for
// the names of its rows.
func EvaluateTable(c *schema.Config, t *Compiled, p Packet, lk Lookup) (*Simulation, error) {
	tbl, err := t.table()
	if err != nil {
		return nil, err
	}
	p.Src, p.Dst = p.Src.Unmap(), p.Dst.Unmap()
	env := nftwalk.Env{Route: lk.Route, RouteType: lk.RouteType, Local: lk.Local, IfAddr: lk.IfAddr, SetHas: func(s *nft.Set, a netip.Addr) (bool, bool) {
		if list, ok := t.Contents[s.Name]; ok {
			return nft.Contains(list, a), true
		}
		if strings.HasPrefix(s.Alias, "=") || lk.Alias == nil {
			return false, false
		}
		ans := lk.Alias(s.Alias, a)
		return ans.Match && !ans.Disabled, true
	}}
	res, err := tbl.Walk(nftwalk.Packet{Src: p.Src, Dst: p.Dst, Proto: p.Proto, SPort: p.SPort, DPort: p.DPort, ICMPType: p.ICMP, In: p.In, Out: p.Out, Mark: p.Mark, TTL: p.TTL}, env)
	if err != nil {
		return nil, err
	}
	return simulationOf(c, p, lk, res), nil
}

// simulationOf puts a walk into the simulator's answer.
func simulationOf(c *schema.Config, p Packet, lk Lookup, res *nftwalk.Result) *Simulation {
	sim := &Simulation{Route: res.Route, Verdict: res.Verdict}
	if res.Gateway.IsValid() {
		sim.Gateway = res.Gateway.String()
	}
	// The pair: the pair chain the dispatch went to. Without one, the zones the packet's interfaces
	// are in, as far as it got.
	var pair fwschema.Pair
	for _, ch := range res.Entered {
		if rest, ok := strings.CutPrefix(ch, "pair_"); ok {
			if from, to, ok := strings.Cut(rest, "."); ok {
				pair = fwschema.Pair{From: from, To: to}
				break
			}
		}
	}
	if pair.From != "" {
		sim.FromZone, sim.ToZone, sim.Pair = pair.From, pair.To, pair.String()
	} else {
		sim.FromZone, sim.ToZone = "self", "self"
		if p.In != "" {
			sim.FromZone, _ = fwschema.ZoneOf(c, p.In)
		}
		// Dropped ahead of the route decision (at raw, say): where it was going, as the route says.
		local, dev := res.Local, res.Route
		if !local && dev == "" {
			switch {
			case lk.Local != nil && lk.Local(p.Dst):
				local = true
			case p.Out != "":
				dev = p.Out
			case lk.Route != nil:
				dev, _, _ = lk.Route(p.Dst, p.Src, p.Mark, p.In)
			}
		}
		if !local {
			sim.ToZone, _ = fwschema.ZoneOf(c, dev)
		}
		if sim.FromZone != "" && sim.ToZone != "" {
			sim.Pair = fwschema.Pair{From: sim.FromZone, To: sim.ToZone}.String()
		}
	}
	switch {
	case res.NotrackBy != nil && strings.HasPrefix(res.NotrackBy.Tag, "implicit:stateless:"):
		sim.Tracking = "stateless"
	case res.State == "untracked":
		sim.Tracking = "untracked"
	case res.State == "invalid":
		sim.Tracking = "invalid"
	case pair.From != "" && fwschema.Stateless(c, pair):
		sim.Tracking = "stateless"
	default:
		sim.Tracking = "stateful"
	}
	if res.State == "invalid" {
		sim.Note = "connection tracking calls this packet invalid, as it starts no connection and belongs to none"
	}
	// Each operator row looked at, in order, once.
	for _, l := range res.Seen {
		if id, ok := ruleTagID(l.Tag); ok {
			label := rowLabel(c, fwschema.RulePath, id)
			if !slices.Contains(sim.Checked, label) {
				sim.Checked = append(sim.Checked, label)
				if r, ok := c.Row(fwschema.RulePath, id); ok {
					sim.Unresolved = append(sim.Unresolved, simUnresolved(r, label, fwschema.Get(&fwschema.Rule, r, "action").Str(), p, lk)...)
				}
			}
		}
	}
	switch {
	case res.NoRoute:
		sim.Rule = "no-route"
		sim.Note = "no route to this address"
		if res.RouteErr != nil && res.RouteErr.Error() != "no route" {
			sim.Note = "the route lookup says: " + res.RouteErr.Error()
		}
	case res.By != nil:
		sim.Rule = tagLabel(c, res.By.Tag, pair)
	case sim.Verdict == "accepted":
		sim.Rule = "default"
	default:
		sim.Rule = "the end of a chain whose policy is drop"
	}
	for _, m := range res.MayMatch {
		sim.MayMatch = append(sim.MayMatch, tagLabel(c, m.Line.Tag, pair)+" ("+strings.Join(m.Why, ", ")+")")
		sim.MayLetIn = sim.MayLetIn || m.CanAccept
	}
	// The new address, as it was always given; the walk's own text where there's none, as for a redirect.
	natTo := func(n *nftwalk.NAT) string {
		if n.Addr.IsValid() && n.Kind != "redirect" {
			return n.Addr.String()
		}
		return n.To
	}
	if res.DNAT != nil {
		sim.NATBefore, sim.NewDst = natTagLabel(c, res.DNAT.Line.Tag), natTo(res.DNAT)
	}
	if res.SNAT != nil && sim.Verdict == "accepted" {
		sim.NATAfter, sim.NewSrc = natTagLabel(c, res.SNAT.Line.Tag), natTo(res.SNAT)
	}
	for _, h := range res.Hooks {
		s := h.Hook + " " + h.Chain + ": "
		switch {
		case h.Verdict == "" && h.Policy:
			s += "passed"
		case h.Policy:
			s += h.Verdict + ", the chain's policy"
		case h.By != nil:
			s += h.Verdict + " by " + tagLabel(c, h.By.Tag, pair)
		default:
			s += h.Verdict
		}
		sim.Path = append(sim.Path, s)
	}
	return sim
}

// ruleTagID is the row a rule's line is from: "rule:<id>" with anything after.
func ruleTagID(tag string) (string, bool) {
	rest, ok := strings.CutPrefix(tag, "rule:")
	if !ok {
		return "", false
	}
	id, _, _ := strings.Cut(rest, ":")
	return id, id != ""
}

func rowLabel(c *schema.Config, path, id string) string {
	if r, ok := c.Row(path, id); ok {
		return ruleLabel(r)
	}
	return id
}

// natTagLabel is the NAT row a line is from, by its name.
func natTagLabel(c *schema.Config, tag string) string {
	switch {
	case strings.HasPrefix(tag, "nat:"):
		id, _, _ := strings.Cut(strings.TrimPrefix(tag, "nat:"), ":")
		return rowLabel(c, fwschema.NATPath, id)
	case strings.HasPrefix(tag, "fold:nr_"):
		id := strings.TrimPrefix(tag, "fold:nr_")
		if i := strings.LastIndex(id, "_"); i > 0 {
			id = id[:i]
		}
		return rowLabel(c, fwschema.NATPath, id)
	}
	return tagLabel(c, tag, fwschema.Pair{})
}

// tagLabel is a line's row in words: an operator row by its name, management, a companion, the
// default, or the box's own row by what it's for. No internal ids.
func tagLabel(c *schema.Config, tag string, pair fwschema.Pair) string {
	if id, ok := ruleTagID(tag); ok {
		return rowLabel(c, fwschema.RulePath, id)
	}
	kind, arg, _ := strings.Cut(tag, ":")
	switch kind {
	case "nat":
		return "NAT " + natTagLabel(c, tag)
	case "mangle":
		id, _, _ := strings.Cut(arg, ":")
		return "mangle " + rowLabel(c, fwschema.ManglePath, id)
	case "rule-map":
		a, b, _ := strings.Cut(arg, ":")
		return "the rules " + rowLabel(c, fwschema.RulePath, a) + " to " + rowLabel(c, fwschema.RulePath, b)
	case "fold":
		if id, ok := strings.CutPrefix(arg, "nc_"); ok {
			return "dnat-companion:" + rowLabel(c, fwschema.NATPath, id)
		}
		return "NAT " + natTagLabel(c, tag)
	case "fold-map":
		return "the port forwards"
	case "implicit":
		return implicitLabel(c, arg, pair)
	}
	if tag == "" {
		return "a line with no tag"
	}
	return tag
}

// implicitLabel is one of the box's own rows in words.
func implicitLabel(c *schema.Config, arg string, pair fwschema.Pair) string {
	kind, name, _ := strings.Cut(arg, ":")
	switch kind {
	case "management", "management-log":
		return "management"
	case "dnat-companion":
		return "dnat-companion:" + rowLabel(c, fwschema.NATPath, name)
	case "default", "default-log", "default-record", "default-log-budget":
		if _, explicit := fwschema.PolicyRow(c, pair); explicit || pair.From == "self" {
			return "default"
		}
		return "default (no row)"
	case "unzoned-deny", "unzoned-log":
		return "unzoned-deny"
	case "tunnel-listen":
		return "tunnel " + name + "'s listen port"
	case "acme-http-01":
		return "the certificate challenge for " + name
	case "check-probe":
		return "a health check's probe"
	case "rpf":
		return "reverse path filtering on zone " + name
	case "wan-guard":
		return "the WAN guard on " + name
	case "mss-clamp":
		return "MSS clamping on " + name
	case "return-path", "return-dropped", "return-source":
		return "the return path"
	case "addon":
		return "addon " + name + "'s own rows"
	case "container-source":
		return "a container's source check"
	}
	if s, ok := implicitWords[kind]; ok {
		return s
	}
	return "the box's own row (" + kind + ")"
}

var implicitWords = map[string]string{
	"pair": "the pair's counter", "established": "established connections", "nd": "neighbour discovery", "mld": "multicast listener messages",
	"dhcp-client": "this box's DHCP client", "dhcp-server": "the DHCP server", "dhcp-relay": "the DHCP relay", "offload": "flow offload",
	"reject-reply": "this box's reject replies", "invalid-drop": "invalid connections", "invalid-log": "invalid connections",
	"record-zones": "the connection's zones", "untracked-drop": "untracked traffic", "untracked-log": "untracked traffic",
	"source-connection-rate": "the per-source connection rate", "source-connection-rate-untracked": "the per-source connection rate",
	"source-connection-rate-log": "the per-source connection rate", "source-connection-limit": "the per-source connection limit",
	"source-connection-limit-untracked": "the per-source connection limit", "source-connection-limit-log": "the per-source connection limit",
	"icmp-errors": "ICMP errors of a connection", "helper-related": "a helper's related connections", "routing-protocol": "a routing protocol's peer",
	"vrrp": "VRRP", "stale-prefix": "the reject of a stale delegated prefix", "takeover-gate": "the takeover gate", "stateless": "the stateless classifier",
	"stateless-miss": "the stateless pair's miss", "stateless-miss-log": "the stateless pair's miss", "loopback": "loopback", "tool": "a tool's own rule",
	"dispatch": "the zone dispatch", "ha-sync-nd": "the HA sync link", "ha-config-sync": "the HA sync link", "ha-state-sync": "the HA sync link",
	"mangle-rows": "the mangle rows", "dnat-companion-record": "a port forward's companion",
}

// simUnresolved says which way a rule went for its aliases' hostnames with no answer, in the words
// the rule's status uses (A-2100).
func simUnresolved(r schema.Row, label, action string, p Packet, lk Lookup) []string {
	var out []string
	deny := action == "drop" || action == "reject"
	for _, m := range []struct {
		field string
		a     netip.Addr
	}{{"src-alias", p.Src}, {"dst-alias", p.Dst}} {
		v := r.Get(m.field).Str()
		if v == "" || lk.Alias == nil {
			continue
		}
		name, neg := strings.CutPrefix(v, "!")
		ans := lk.Alias(name, m.a)
		if len(ans.Unresolved) == 0 || ans.Disabled {
			continue
		}
		nothing := deny && !neg && ans.HostsOnly && fwschema.Get(&fwschema.Rule, r, "unresolved-hostname").Str() != "match-everything"
		st := nft.AliasState{Unavailable: ans.Unavailable, Partial: ans.Partial, HostsOnly: ans.HostsOnly, Unresolved: ans.Unresolved}
		out = append(out, "rule "+label+", "+nft.UnresolvedNote(name, st, deny, neg, nothing))
	}
	return out
}

// inPorts says a port is in one of a list of ports and ranges, or in any, for an empty one.
func inPorts(list []string, port int) bool {
	if len(list) == 0 {
		return true
	}
	for _, pr := range list {
		if lo, hi, _ := fwschema.PortRange(pr); port >= lo && port <= hi {
			return true
		}
	}
	return false
}

// serviceHit says a packet is what a service holds, for the connection views' filters: port is the
// one the service's ports are matched against, and other the one its own source ports are (A-172). A
// service's icmp is ICMPv6 on IPv6, as it compiles.
func serviceHit(c *schema.Config, name string, p Packet, port, other int, lk Lookup) bool {
	flat, ok := fwschema.FlattenService(c, name)
	if !ok {
		return false
	}
	proto := p.Proto
	if proto == "ipv6-icmp" {
		proto = "icmp"
	}
	for _, d := range flat.DynRows {
		ports := d.Ports
		if lk.ServicePorts != nil {
			if over, ok := lk.ServicePorts(d.Name); ok {
				ports = over
			}
		}
		if len(ports) > 0 && slices.Contains(d.Protos, p.Proto) && inPorts(ports, port) && inPorts(d.Src, other) {
			return true
		}
	}
	for _, x := range flat.Ports {
		var src []string
		if x.Src != "" {
			src = []string{x.Src}
		}
		if x.Proto == p.Proto && inPorts([]string{x.Port}, port) && inPorts(src, other) {
			return true
		}
	}
	if slices.Contains(flat.Protos, p.Proto) || slices.Contains(flat.Protos, proto) {
		return true
	}
	if len(flat.ICMP) > 0 && (p.Proto == "icmp" || p.Proto == "ipv6-icmp") && slices.Contains(flat.ICMP, p.ICMP) {
		return true
	}
	return false
}

func natName(r schema.Row) string {
	if n := r.Get("name").Str(); n != "" {
		return n
	}
	return r.ID
}

func (s *Firewall) simulate(ctx context.Context, args map[string]any) (map[string]any, error) {
	e, err := s.target(ctx, args)
	if err != nil {
		return nil, err
	}
	src, err1 := netip.ParseAddr(strArg(args, "src"))
	dst, err2 := netip.ParseAddr(strArg(args, "dst"))
	if err1 != nil || err2 != nil {
		return nil, recon.BadArg("src", "E-FW-82", "src and dst must be addresses")
	}
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return nil, recon.BadArg("dst", "E-FW-83", "src and dst must be the same family")
	}
	proto := strArg(args, "proto")
	if proto == "icmp" && src.Is6() {
		proto = "ipv6-icmp"
	}
	p := Packet{Src: src, Dst: dst, Proto: proto, SPort: intArg(args, "sport", 0), DPort: intArg(args, "dport", 0), ICMP: strArg(args, "icmp-type"),
		In: strArg(args, "in-interface"), Out: strArg(args, "out-interface"), Mark: uint32(intArg(args, "mark", 0)), TTL: intArg(args, "ttl", 0)}
	dsvc, ssvc := strArg(args, "dst-service"), strArg(args, "src-service")
	if dsvc != "" && ssvc != "" {
		return nil, recon.BadArg("src-service", "E-FW-84", "give dst-service or src-service, not both")
	}
	hc := e.HeldConfig()
	t, err := s.simTable(e)
	if err != nil {
		return nil, err
	}
	if dsvc == "" && ssvc == "" {
		if proto == "" {
			return nil, recon.BadArg("proto", "E-FW-85", "proto is required, unless a service says it")
		}
		return s.simulateOne(hc, t, p)
	}
	if proto != "" {
		return nil, recon.BadArg("proto", "E-FW-86", "a service says its own protocols, so proto can't be given with it")
	}
	if dsvc != "" && p.DPort != 0 || ssvc != "" && p.SPort != 0 {
		return nil, recon.BadArg("dport", "E-FW-87", "a service says its own ports, so give dport with src-service, or sport with dst-service")
	}
	name, toDst := dsvc, true
	if ssvc != "" {
		name, toDst = ssvc, false
	}
	packets, err := ServicePackets(hc, name, p, toDst, s.Aliases.PortsIn(hc))
	if err != nil {
		return nil, err
	}
	var answers []map[string]any
	for _, q := range packets {
		one, err := s.simulateOne(hc, t, q)
		if err != nil {
			return nil, err
		}
		one["proto"], one["sport"], one["dport"] = q.Proto, q.SPort, q.DPort
		if q.ICMP != "" {
			one["icmp-type"] = q.ICMP
		}
		answers = append(answers, one)
	}
	return map[string]any{"service": name, "answers": answers}, nil
}

// simTable is the table the box would load for an effective config, with its numbers filled in
// where a candidate has none yet.
func (s *Firewall) simTable(e *schema.Effective) (*Compiled, error) {
	reg := e.Registry
	if reg == nil {
		r, err := simRegistry()
		if err != nil {
			return nil, err
		}
		reg = r
	}
	se := simEffective(reg, e.Config, e.IDs)
	se.Managed, se.Dynamic = e.Managed, e.Dynamic
	d, err := s.Compile(se)
	if err != nil {
		return nil, err
	}
	return &Compiled{Out: d.Out, Contents: d.Contents}, nil
}

// ServicePackets is one packet for each protocol and port a service holds, as it's matched now: a
// range by its first port. toDst says the service is the destination, and otherwise the source.
func ServicePackets(c *schema.Config, name string, p Packet, toDst bool, ports func(string) ([]string, bool)) ([]Packet, error) {
	flat, ok := fwschema.FlattenService(c, name)
	if !ok {
		return nil, recon.BadArg("service", "E-FW-88", "there's no service called %s", name)
	}
	var out []Packet
	// src is the service's own source port, which goes on the other side (A-172).
	add := func(proto, port, src string) {
		q := p
		q.Proto = proto
		if proto == "icmp" && p.Src.Is6() {
			q.Proto = "ipv6-icmp"
		}
		set := func(v string, dst, keep bool) {
			if v == "" {
				return
			}
			lo, _, _ := fwschema.PortRange(v)
			switch {
			case dst && (!keep || q.DPort == 0):
				q.DPort = lo
			case !dst && (!keep || q.SPort == 0):
				q.SPort = lo
			}
		}
		set(port, toDst, false)
		// The other port is the caller's, if it gave one, so a near miss can be asked about.
		set(src, !toDst, true)
		out = append(out, q)
	}
	for _, x := range flat.Ports {
		add(x.Proto, x.Port, x.Src)
	}
	for _, d := range flat.DynRows {
		list := d.Ports
		if ports != nil {
			if over, ok := ports(d.Name); ok {
				list = over
			}
		}
		if len(list) > 0 {
			for _, x := range fwschema.Pairs(d.Protos, list, d.Src) {
				add(x.Proto, x.Port, x.Src)
			}
		}
	}
	for _, pr := range flat.Protos {
		if pr == "icmp" || pr == "ipv6-icmp" {
			// An ICMP packet needs a type: echo-request stands for the protocol.
			q := p
			q.Proto, q.ICMP = map[bool]string{true: "icmp", false: "ipv6-icmp"}[p.Src.Is4()], "echo-request"
			out = append(out, q)
			continue
		}
		add(pr, "", "")
	}
	for _, t := range flat.ICMP {
		if slices.Contains(fwschema.ICMPFamilies(t), map[bool]int{true: 4, false: 6}[p.Src.Is4()]) {
			q := p
			q.Proto, q.ICMP = map[bool]string{true: "icmp", false: "ipv6-icmp"}[p.Src.Is4()], t
			out = append(out, q)
		}
	}
	if len(out) == 0 {
		return nil, recon.Refused("E-FW-89", "service %s has nothing a packet of this family can be", name)
	}
	return out, nil
}

// serviceTraceMatches is a service as nft matches, one for each alternative, each ending in a space.
func serviceTraceMatches(c *schema.Config, name string, ports func(string) ([]string, bool)) ([]string, error) {
	flat, ok := fwschema.FlattenService(c, name)
	if !ok {
		return nil, recon.BadArg("service", "E-FW-88", "there's no service called %s", name)
	}
	var out []string
	for _, x := range flat.Ports {
		if x.Src != "" {
			out = append(out, fmt.Sprintf("meta l4proto %s th dport %s th sport %s ", x.Proto, x.Port, x.Src))
			continue
		}
		out = append(out, fmt.Sprintf("meta l4proto %s th dport %s ", x.Proto, x.Port))
	}
	for _, d := range flat.DynRows {
		list := d.Ports
		if ports != nil {
			if over, ok := ports(d.Name); ok {
				list = over
			}
		}
		for _, pr := range d.Protos {
			for _, port := range list {
				out = append(out, fmt.Sprintf("meta l4proto %s th dport %s ", pr, port))
			}
		}
	}
	for _, pr := range flat.Protos {
		if pr == "icmp" {
			out = append(out, "meta l4proto { icmp, ipv6-icmp } ")
			continue
		}
		out = append(out, "meta l4proto "+nft.L4Proto(pr)+" ")
	}
	for _, t := range flat.ICMP {
		for _, f := range fwschema.ICMPFamilies(t) {
			out = append(out, map[int]string{4: "icmp", 6: "icmpv6"}[f]+" type "+t+" ")
		}
	}
	if len(out) == 0 {
		return nil, recon.Refused("E-FW-89", "service %s has nothing to trace yet", name)
	}
	return out, nil
}

func (s *Firewall) simulateOne(hc *schema.Config, t *Compiled, p Packet) (map[string]any, error) {
	world, _ := s.snapshot()
	if w, err := readWorld(); err == nil {
		world = w
	}
	sim, err := EvaluateTable(hc, t, p, s.simLookup(hc, world))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"route": sim.Route, "gateway": sim.Gateway, "from-zone": sim.FromZone, "to-zone": sim.ToZone, "pair": sim.Pair, "tracking": sim.Tracking,
		"rows-checked": sim.Checked, "rule": sim.Rule, "verdict": sim.Verdict, "dst-nat-rule": sim.NATBefore, "translated-dst": sim.NewDst,
		"src-nat-rule": sim.NATAfter, "translated-src": sim.NewSrc, "note": sim.Note, "may-match": sim.MayMatch, "unresolved-hostnames": sim.Unresolved,
		"path": sim.Path,
	}, nil
}

// simLookup is how the simulator asks the running box about what config doesn't hold.
func (s *Firewall) simLookup(c *schema.Config, world World) Lookup {
	return Lookup{
		Route:        RouteLookup,
		RouteType:    RouteTypeLookup,
		ServicePorts: s.Aliases.PortsIn(c),
		State:        func(name string) nft.AliasState { return s.Aliases.State(c, name) },
		Alias: func(name string, a netip.Addr) AliasAnswer {
			st := s.Aliases.State(c, name)
			ans := AliasAnswer{Unavailable: st.Unavailable, Partial: st.Partial, Disabled: st.Disabled, HostsOnly: st.HostsOnly, Unresolved: st.Unresolved}
			if st.Unavailable && !st.Partial && !st.HostsOnly {
				return ans
			}
			v4, v6 := s.Aliases.Contents(c, name)
			list := v6
			if a.Is4() {
				list = v4
			}
			ans.Match = nft.Contains(list, a)
			return ans
		},
		Local: func(a netip.Addr) bool {
			for _, addrs := range world.Addrs {
				for _, x := range addrs {
					if x.Addr == a {
						return true
					}
				}
			}
			return false
		},
		IfAddr: world.ifAddr,
	}
}

// ifAddr is an interface's first address of a family, global ones first, as masquerade and redirect
// take one.
func (w World) ifAddr(dev string, v6 bool) (netip.Addr, bool) {
	var ll netip.Addr
	for _, a := range w.Addrs[dev] {
		if a.Addr.Is6() != v6 {
			continue
		}
		if a.Addr.IsLinkLocalUnicast() {
			if !ll.IsValid() {
				ll = a.Addr
			}
			continue
		}
		return a.Addr, true
	}
	return ll, ll.IsValid()
}

// sysctlInt reads one of conntrack's numbers.
func sysctlInt(name string) int64 {
	b, err := readSysctl(name)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(b, 10, 64)
	return n
}
