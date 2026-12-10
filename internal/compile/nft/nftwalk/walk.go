package nftwalk

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
)

// Packet is the first packet of a new connection, as it's described: a TCP one is its SYN.
type Packet struct {
	Src, Dst     netip.Addr
	Proto        string // a name nft knows (tcp, udp, icmp, ipv6-icmp, gre ...) or a number
	SPort, DPort int
	ICMPType     string // a name or a number, for ICMP
	// In is the interface it arrives on, and empty for what the box sends. Out, if set, is the
	// interface it leaves by, in place of the route lookup.
	In, Out string
	Mark    uint32
	// TTL is its TTL or hop limit, or 0 for not given.
	TTL int
}

// Env is what the walk asks the box, as nothing in the table says it.
type Env struct {
	// Route is the interface and gateway a packet to dst leaves by, from src, with a mark, arriving on
	// in (empty for the box's own).
	Route func(dst, src netip.Addr, mark uint32, in string) (string, netip.Addr, error)
	// RouteType is the type the kernel's route lookup gives an address (local, broadcast, multicast, anycast, unicast, or
	// "" when it can't say), for fib's type. Nil, or "", leaves the type unknown.
	RouteType func(dst netip.Addr, mark uint32, in string) string
	// Local says an address is the box's own.
	Local func(netip.Addr) bool
	// IfAddr is an interface's address of a family, for masquerade and redirect.
	IfAddr func(dev string, v6 bool) (netip.Addr, bool)
	// SetHas says whether a set the control plane fills (an alias's, an interface's addresses) holds
	// an address. known false is "can't say".
	SetHas func(s *nft.Set, a netip.Addr) (has, known bool)
}

// Line is one line of a chain, as the walk met it.
type Line struct {
	Chain string
	Index int
	Tag   string
	Text  string
}

// Hook is one base chain the packet went through, and how it left it.
type Hook struct {
	Hook, Chain string
	// Verdict is accept, drop or reject, or "" for a chain that ended with no verdict and its policy
	// accepted.
	Verdict string
	Policy  bool // the chain's own policy decided
	By      *Line
}

// MayMatch is a line the walk couldn't decide, because it needs something the described packet
// doesn't carry. The walk went on as if it didn't match.
type MayMatch struct {
	Line Line
	Why  []string
	// Effect is what it would do: accept, drop, reject, jump, goto, return, mark, nat, notrack.
	Effect string
	// CanAccept says taking it could let the packet in, which a deny can't.
	CanAccept bool
}

// NAT is a translation the walk made.
type NAT struct {
	Line Line
	Kind string // dnat, snat, masquerade, redirect
	// To is the new address and port, as nft would write them, or a phrase for what isn't known.
	To string
	// Addr is the new address, when it's known.
	Addr netip.Addr
}

// Result is the walk's answer.
type Result struct {
	// Verdict is accepted, dropped or rejected.
	Verdict string
	// By is the line that decided it: the drop or reject, or the accept in the last chain whose
	// policy is drop. Nil when a chain's policy decided.
	By    *Line
	Hooks []Hook
	// Entered is each regular chain entered, in order.
	Entered []string
	// Seen is each line looked at, in order.
	Seen     []Line
	MayMatch []MayMatch
	DNAT     *NAT
	SNAT     *NAT
	// State is what conntrack made of it: new, untracked or invalid.
	State     string
	NotrackBy *Line
	Local     bool
	// Route is the interface it leaves by, with the gateway, and the route lookup's error.
	Route    string
	Gateway  netip.Addr
	RouteErr error
	// NoRoute says the walk stopped at the route lookup.
	NoRoute bool
}

// Table is a compiled table, parsed once for any number of walks.
type Table struct {
	out    *nft.Output
	chains map[string][]*line
	rules  map[string][]nft.Rule
	sets   map[string]*nft.Set
	elems  map[string][]elem
	bases  []base
	effect map[string]int // 0 unknown, 1 working, 2 no, 3 yes
}

type base struct {
	name, typ, hook, device string
	prio                    int
	policyDrop              bool
}

var prioNames = map[string]int{"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100}

// Load parses a compiled table. A line it can't read is kept, and named when the walk meets it.
func Load(out *nft.Output) (*Table, error) {
	t := &Table{out: out, chains: map[string][]*line{}, rules: map[string][]nft.Rule{}, sets: map[string]*nft.Set{}, elems: map[string][]elem{}, effect: map[string]int{}}
	for i := range out.Sets {
		s := &out.Sets[i]
		t.sets[s.Name] = s
		t.elems[s.Name] = elemsOf(s.Elements)
	}
	for _, c := range out.Chains {
		var ls []*line
		for _, r := range c.Rules {
			ls = append(ls, parseLine(r.Text, r.Tag))
		}
		t.chains[c.Name] = ls
		t.rules[c.Name] = c.Rules
		if c.Base == "" {
			continue
		}
		b, err := parseBase(c.Name, c.Base)
		if err != nil {
			return nil, err
		}
		t.bases = append(t.bases, b)
	}
	sort.SliceStable(t.bases, func(i, j int) bool { return t.bases[i].prio < t.bases[j].prio })
	return t, nil
}

// Unreadable lists each line the walker can't parse, with why, for a test to refuse.
func (t *Table) Unreadable() []string {
	var out []string
	for _, c := range t.out.Chains {
		for i, l := range t.chains[c.Name] {
			if l.err != nil {
				out = append(out, fmt.Sprintf("%s[%d] %s: %v", c.Name, i, l.text, l.err))
			}
		}
	}
	return out
}

func parseBase(name, decl string) (base, error) {
	b := base{name: name}
	for _, part := range strings.Split(decl, ";") {
		f := strings.Fields(part)
		for i := 0; i < len(f); i++ {
			switch f[i] {
			case "type":
				i++
				b.typ = f[i]
			case "hook":
				i++
				b.hook = f[i]
			case "device":
				i++
				b.device = unquote(f[i])
			case "priority":
				rest := f[i+1:]
				i = len(f)
				p, ok := prioNames[rest[0]]
				if !ok {
					n, err := strconv.Atoi(rest[0])
					if err != nil {
						return b, fmt.Errorf("chain %s: priority %q", name, strings.Join(rest, " "))
					}
					p = n
				}
				if len(rest) == 3 {
					n, err := strconv.Atoi(rest[2])
					if err != nil {
						return b, fmt.Errorf("chain %s: priority %q", name, strings.Join(rest, " "))
					}
					if rest[1] == "-" {
						n = -n
					}
					p += n
				}
				b.prio = p
			case "policy":
				i++
				b.policyDrop = f[i] == "drop"
			}
		}
	}
	if b.typ == "" || b.hook == "" {
		return b, fmt.Errorf("chain %s: a base chain with no type or hook: %q", name, decl)
	}
	return b, nil
}

// state is the packet as the walk has it, with its connection.
type state struct {
	v6                 bool
	src, dst           netip.Addr
	srcWhy, dstWhy     string // set when not known
	proto              int
	sport, dport       int
	icmp               int // -1 for none
	ttl                int // -1 for not known
	dscp               int
	iif, oif           string
	mark               uint32
	markWhy            string
	ct                 bool // conntrack has an entry for it
	ctDone             bool // conntrack has seen it
	ctState            uint64
	ctStatus           uint64
	ctMark             uint32
	labels             map[int]bool
	helper             string
	origSrc, origDst   netip.Addr
	origSport, origDpt int
	toBox              bool
	local              bool
	output             bool // the box sent it
	routed             bool
}

type walker struct {
	t     *Table
	env   Env
	p     Packet
	s     state
	res   *Result
	depth int
}

// Walk walks a packet through the table.
func (t *Table) Walk(p Packet, env Env) (*Result, error) {
	proto, ok := ProtoNumber(p.Proto)
	if !ok {
		return nil, fmt.Errorf("protocol %q isn't one nft knows", p.Proto)
	}
	if !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4() != p.Dst.Is4() {
		return nil, errors.New("the source and destination must be addresses of one family")
	}
	v6 := p.Src.Is6()
	if v6 && proto == 1 {
		proto = 58
	}
	s := state{v6: v6, src: p.Src.Unmap(), dst: p.Dst.Unmap(), proto: proto, icmp: -1, ttl: -1, dscp: -1, iif: p.In, mark: p.Mark, output: p.In == ""}
	if hasPorts(proto) {
		s.sport, s.dport = p.SPort, p.DPort
	}
	if proto == 1 || proto == 58 {
		if p.ICMPType == "" {
			return nil, errors.New("an ICMP packet needs its type")
		}
		n, ok := ICMPType(p.ICMPType, v6)
		if !ok {
			return nil, fmt.Errorf("ICMP type %q isn't one of this family's", p.ICMPType)
		}
		s.icmp = n
		// Neighbour discovery is only valid with a hop limit of 255, so that's what it has.
		if v6 && n >= 133 && n <= 137 {
			s.ttl = 255
		}
	}
	if p.TTL > 0 {
		s.ttl = p.TTL
	}
	s.origSrc, s.origDst, s.origSport, s.origDpt = s.src, s.dst, s.sport, s.dport
	w := &walker{t: t, env: env, p: p, s: s, res: &Result{}}
	w.run()
	return w.res, nil
}

func (w *walker) run() {
	r := w.res
	if !w.s.output {
		for _, b := range w.t.bases {
			if b.hook == "ingress" && b.device == w.s.iif && !w.base(b) {
				return
			}
		}
		if !w.hook("prerouting") {
			return
		}
		w.s.local = w.s.toBox || w.takesLocally(w.s.dst)
		r.Local = w.s.local
		if w.s.local {
			w.hook("input")
			return
		}
		if !w.routeOut() {
			return
		}
		if !w.hook("forward") {
			return
		}
		w.hook("postrouting")
		return
	}
	w.s.local = w.isLocal(w.s.dst)
	r.Local = w.s.local
	if w.s.local {
		w.s.oif, w.s.routed, r.Route = "lo", true, "lo"
	} else if !w.routeOut() {
		return
	}
	if !w.hook("output") {
		return
	}
	w.hook("postrouting")
}

func (w *walker) isLocal(a netip.Addr) bool { return w.env.Local != nil && w.env.Local(a) }

// takesLocally is whether the kernel delivers a packet that arrives for a to the box's input, rather
// than routing it: an address of the box, and also a multicast group, the limited broadcast and a
// broadcast address of a subnet the box is on, which a route lookup calls broadcast.
func (w *walker) takesLocally(a netip.Addr) bool {
	if w.isLocal(a) || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	if w.env.RouteType != nil {
		switch w.env.RouteType(a, 0, w.s.iif) {
		case "local", "broadcast", "multicast":
			return true
		}
	}
	return false
}

// routeOut is the route decision for what isn't the box's own.
func (w *walker) routeOut() bool {
	r := w.res
	if w.p.Out != "" {
		w.s.oif, w.s.routed, r.Route = w.p.Out, true, w.p.Out
		return true
	}
	if w.env.Route == nil {
		r.RouteErr = errors.New("no route lookup was given")
		r.NoRoute, r.Verdict = true, "dropped"
		return false
	}
	if w.s.dstWhy != "" {
		r.RouteErr = errors.New("the destination isn't known: " + w.s.dstWhy)
		r.NoRoute, r.Verdict = true, "dropped"
		return false
	}
	dev, gw, err := w.env.Route(w.s.dst, w.s.src, w.s.mark, w.s.iif)
	if err != nil || dev == "" {
		if err == nil {
			err = errors.New("no route")
		}
		r.RouteErr, r.NoRoute, r.Verdict = err, true, "dropped"
		return false
	}
	w.s.oif, w.s.routed, r.Route, r.Gateway = dev, true, dev, gw
	return true
}

// hook runs a hook's base chains by priority, with conntrack at -200 for prerouting and output. It
// says whether the packet goes on.
func (w *walker) hook(h string) bool {
	tracked := h != "prerouting" && h != "output"
	for _, b := range w.t.bases {
		if b.hook != h {
			continue
		}
		if !tracked && b.prio >= -200 {
			w.conntrack()
			tracked = true
		}
		if b.typ == "nat" && w.s.ctState != ctNew {
			continue // only a new connection's first packet meets the NAT chains
		}
		if !w.base(b) {
			return false
		}
		if h == "output" && b.typ == "route" && w.s.mark != w.p.Mark && !w.s.local && w.p.Out == "" {
			// A route chain that changed the mark has the packet routed again.
			if !w.routeOut() {
				return false
			}
		}
	}
	if !tracked {
		w.conntrack()
	}
	if w.res.Verdict == "" && (h == "input" || h == "postrouting") {
		w.res.Verdict = "accepted"
	}
	return true
}

// conntrack is what the kernel's connection tracking makes of the first packet.
func (w *walker) conntrack() {
	s := &w.s
	r := w.res
	s.ctDone = true
	switch {
	case s.ctState == ctUntracked:
		r.State = "untracked"
		return
	case s.proto == 1:
		switch s.icmp {
		case 8, 13, 15, 17:
			s.ctState = ctNew
		default:
			s.ctState = ctInvalid // an error or a reply with no connection
		}
	case s.proto == 58:
		switch {
		case s.icmp == 128 || s.icmp == 139:
			s.ctState = ctNew
		case s.icmp >= 130 && s.icmp <= 136 || s.icmp == 143:
			s.ctState = ctUntracked // neighbour discovery and listener messages aren't tracked
		default:
			s.ctState = ctInvalid
		}
	default:
		s.ctState = ctNew
	}
	s.ct = s.ctState == ctNew
	r.State = map[uint64]string{ctNew: "new", ctUntracked: "untracked", ctInvalid: "invalid"}[s.ctState]
}

type verdict int

const (
	vNone verdict = iota // fell off the end, or return
	vAccept
	vDrop
	vReject
)

// base runs one base chain. It says whether the packet goes on.
func (w *walker) base(b base) bool {
	v, by := w.chain(b.name)
	h := Hook{Hook: b.hook, Chain: b.name, By: by}
	switch v {
	case vAccept:
		h.Verdict = "accept"
	case vDrop:
		h.Verdict = "drop"
	case vReject:
		h.Verdict = "reject"
	default:
		h.Policy = true
		h.By = nil
		if b.policyDrop {
			h.Verdict = "drop"
			v = vDrop
		}
	}
	w.res.Hooks = append(w.res.Hooks, h)
	switch v {
	case vDrop, vReject:
		w.res.Verdict = map[verdict]string{vDrop: "dropped", vReject: "rejected"}[v]
		w.res.By = h.By
		return false
	}
	if v == vAccept && b.policyDrop {
		w.res.By = h.By
	}
	return true
}

func (w *walker) chain(name string) (verdict, *Line) {
	w.depth++
	defer func() { w.depth-- }()
	if w.depth > 64 {
		return vDrop, &Line{Chain: name, Text: "chains nested too deep"}
	}
	lines, ok := w.t.chains[name]
	if !ok {
		return vNone, nil
	}
	if !w.isBase(name) {
		w.res.Entered = append(w.res.Entered, name)
	}
	for i, l := range lines {
		ln := Line{Chain: name, Index: i, Tag: l.tag, Text: l.text}
		w.res.Seen = append(w.res.Seen, ln)
		for _, f := range w.t.rules[name][i].Folded {
			w.res.Seen = append(w.res.Seen, Line{Chain: name, Index: i, Tag: f.Tag, Text: f.Text})
		}
		v, by, stop := w.line(name, i, l, ln)
		if stop {
			return v, by
		}
	}
	return vNone, nil
}

func (w *walker) isBase(name string) bool {
	for _, b := range w.t.bases {
		if b.name == name {
			return true
		}
	}
	return false
}

// line evaluates one line. stop says the chain ends here, with v.
func (w *walker) line(chain string, idx int, l *line, ln Line) (v verdict, by *Line, stop bool) {
	if l.err != nil {
		w.may(ln, []string{"a line the simulator can't read (" + l.err.Error() + ")"}, "unknown", true)
		return vNone, nil, false
	}
	var whys []string
	pending := "" // the first effect after something unknown
	canAccept := false
	note := func(effect string, accept bool) {
		if pending == "" {
			pending = effect
		}
		canAccept = canAccept || accept
	}
	for _, it := range l.items {
		switch it.kind {
		case iMatch:
			r, why := w.match(it)
			if r == no {
				return vNone, nil, false
			}
			if r == unk {
				whys = append(whys, why)
			}
		case iStateful:
			if it.fam == 4 && w.s.v6 || it.fam == 6 && !w.s.v6 {
				return vNone, nil, false
			}
			whys = append(whys, w.statefulWhy(it))
		case iStmt:
			if it.fam == 4 && w.s.v6 || it.fam == 6 && !w.s.v6 {
				return vNone, nil, false
			}
			if !it.effect {
				continue
			}
			if len(whys) > 0 {
				note(it.stmt, false)
				continue
			}
			if it.stmt == "notrack" && !w.s.ctDone {
				w.s.ctState = ctUntracked
				w.res.NotrackBy = &ln
			}
		case iAssign:
			if !assignEffect(it.lhs.field) {
				continue
			}
			if len(whys) > 0 {
				note("mark", true)
				continue
			}
			w.assign(it)
		case iNAT:
			if len(whys) > 0 {
				note("nat", true)
				continue
			}
			if done, miss := w.nat(it.nat, ln); miss {
				return vNone, nil, false
			} else if done {
				return vAccept, &ln, true
			}
		case iVerdict:
			if len(whys) > 0 {
				eff, acc := w.verdictEffect(chain, idx, it)
				if eff != "" {
					note(eff, acc)
				}
				break
			}
			return w.verdict(it, ln)
		case iVmap:
			key := w.value(it.lhs)
			if key.brk {
				return vNone, nil, false
			}
			el, r, ewhy := w.lookupVmap(it, key)
			if r == unk {
				whys = append(whys, ewhy)
			}
			if r == no {
				return vNone, nil, false
			}
			if len(whys) > 0 {
				// Any of its targets may be taken.
				for _, e := range it.vmap {
					vi := verdictItem(e.val)
					if eff, acc := w.verdictEffect(chain, idx, vi); eff != "" {
						note(eff, acc)
					}
				}
				break
			}
			return w.verdict(verdictItem(el.val), ln)
		}
	}
	if len(whys) > 0 && pending != "" {
		w.may(ln, whys, pending, canAccept)
	}
	return vNone, nil, false
}

func isBreak(why string) bool { return why == breakWhy }

const breakWhy = "\x00break"

func verdictItem(val []string) item {
	it := item{kind: iVerdict}
	if len(val) > 0 {
		it.verdict = val[0]
	}
	if len(val) > 1 {
		it.target = val[1]
	}
	return it
}

func (w *walker) may(ln Line, whys []string, effect string, accept bool) {
	w.res.MayMatch = append(w.res.MayMatch, MayMatch{Line: ln, Why: dedupe(whys), Effect: effect, CanAccept: accept})
}

func dedupe(xs []string) []string {
	var out []string
	for _, x := range xs {
		if !contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// verdictEffect says what an undecided verdict could do: "" for nothing the walk would see.
func (w *walker) verdictEffect(chain string, idx int, it item) (string, bool) {
	switch it.verdict {
	case "accept":
		return "accept", true
	case "drop", "reject", "queue":
		return it.verdict, false
	case "continue":
		return "", false
	case "return":
		if w.t.restHasEffect(chain, idx+1) {
			return "return", true
		}
		return "", false
	case "jump":
		if w.t.chainHasEffect(it.target) {
			return "jump", w.t.chainCanAccept(it.target)
		}
		return "", false
	case "goto":
		// A goto into a chain that ends with no verdict also skips the rest of this one.
		if w.t.chainHasEffect(it.target) || w.t.restHasEffect(chain, idx+1) {
			return "goto", w.t.chainCanAccept(it.target)
		}
		return "", false
	}
	return "", false
}

func (w *walker) verdict(it item, ln Line) (verdict, *Line, bool) {
	switch it.verdict {
	case "accept":
		return vAccept, &ln, true
	case "drop", "queue":
		return vDrop, &ln, true
	case "reject":
		return vReject, &ln, true
	case "return":
		return vNone, nil, true
	case "continue":
		return vNone, nil, false
	case "jump":
		v, by := w.chain(it.target)
		if v != vNone {
			return v, by, true
		}
		return vNone, nil, false
	case "goto":
		v, by := w.chain(it.target)
		return v, by, true
	}
	return vNone, nil, false
}

// assignEffect says a set statement changes something the walk reads later.
func assignEffect(field string) bool {
	switch field {
	case "meta mark", "ct mark", "ct label", "ct helper", "ip dscp", "ip6 dscp", "ip ttl", "ip6 hoplimit":
		return true
	}
	return false
}

func (w *walker) assign(it item) {
	s := &w.s
	v := w.valueAs(it.val, ftype(it.lhs.field))
	if v.brk {
		return
	}
	why := v.why
	switch it.lhs.field {
	case "meta mark":
		if why != "" {
			s.markWhy = why
			return
		}
		s.mark = uint32(v.n)
	case "ct mark":
		if !s.ct {
			return
		}
		if why == "" {
			s.ctMark = uint32(v.n)
		}
	case "ct label":
		if !s.ct || why != "" {
			return
		}
		if s.labels == nil {
			s.labels = map[int]bool{}
		}
		s.labels[int(v.n)] = true
	case "ct helper":
		if s.ct {
			s.helper = unquote(it.val.tok)
		}
	case "ip dscp", "ip6 dscp":
		if (it.lhs.field == "ip6 dscp") == s.v6 {
			if why != "" {
				s.dscp = -1
			} else {
				s.dscp = int(v.n)
			}
		}
	case "ip ttl", "ip6 hoplimit":
		if (it.lhs.field == "ip6 hoplimit") == s.v6 {
			if why != "" {
				s.ttl = -1
			} else {
				s.ttl = int(v.n)
			}
		}
	}
}

// statefulWhy is a stateful match in words.
func (w *walker) statefulWhy(it item) string {
	switch {
	case it.why == "exthdr" || strings.HasPrefix(it.why, "exthdr ") || strings.HasPrefix(it.why, "hbh") || strings.HasPrefix(it.why, "dst ") || strings.HasPrefix(it.why, "rt "):
		return "the IPv6 extension headers"
	case strings.HasPrefix(it.why, "ip option"):
		return "the IPv4 options"
	case strings.HasPrefix(it.why, "sctp chunk"):
		return "the SCTP chunks"
	case strings.HasPrefix(it.why, "tcp option"):
		return "the TCP options"
	}
	return it.why
}
