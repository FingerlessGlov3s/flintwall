package nft

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// companions lists each pair's companion rows, by the pair each NAT rule's traffic lands in.
func (c *compiler) companions() map[fw.Pair][]schema.Row {
	out := map[fw.Pair][]schema.Row{}
	route := c.in.Route
	if route == nil {
		route = fw.ConfigRoute(c.c)
	}
	for _, r := range c.c.Rows(fw.NATPath) {
		if c.off(fw.NATPath, r) || !fw.Get(&fw.NAT, r, "companion-accept").Bool() {
			continue
		}
		p, ok := fw.CompanionPair(c.c, r, route)
		if !ok {
			c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" has no companion row yet: where it goes can't be worked out")
			continue
		}
		out[p] = append(out[p], r)
	}
	return out
}

// companionRow accepts exactly one NAT rule's translated traffic: what it translated, and what it
// translated it to, in the pair that traffic lands in.
func (c *compiler) companionRow(p fw.Pair, n schema.Row, ch *Chain) {
	fam := fw.Get(&fw.NAT, n, "family").Str()
	word := "ip"
	f := 4
	if fam == "ipv6" {
		word, f = "ip6", 6
	}
	match := "ct status dnat meta nfproto ipv4"
	if f == 6 {
		match = "ct status dnat meta nfproto ipv6"
	}
	none := func(why string) {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(n)+" has no companion row: "+why)
	}
	if !n.Get("dst-service").IsZero() || !n.Get("src-service").IsZero() {
		none("a service can't be matched once it's translated")
		return
	}
	if to := n.Get("to-addresses").Str(); to != "" {
		match += " " + word + " daddr " + to
	}
	lists := func(prefix string, items []schema.Value) {
		var pos, neg []string
		for _, it := range items {
			if v, isNeg := splitNeg(it.Str()); isNeg {
				neg = append(neg, v)
			} else {
				pos = append(pos, v)
			}
		}
		if len(pos) > 0 {
			match += " " + prefix + " " + setText(pos)
		}
		if len(neg) > 0 {
			match += " " + prefix + " != " + setText(neg)
		}
	}
	lists("meta l4proto", n.Get("protocol").Items())
	// What the rule matched before it translated, or this would let in another rule's traffic to
	// the same host.
	lists("ct original proto-dst", n.Get("dst-port").Items())
	lists("th sport", n.Get("src-port").Items())
	if s := n.Get("in-interface").Str(); s != "" {
		name, neg := splitNeg(s)
		match += " " + c.ifMatch("iifname", name, neg)
	}
	for _, m := range []struct{ field, prefix string }{{"src-address", word + " saddr"}, {"dst-address", "ct original " + word + " daddr"}} {
		s, ok := addrMatch(m.prefix, n.Get(m.field).Items(), f, false)
		if !ok {
			none(m.field + " has nothing of this family")
			return
		}
		if s != "" {
			match += " " + s
		}
	}
	for _, m := range []struct{ field, expr string }{{"src-alias", word + " saddr"}, {"dst-alias", "ct original " + word + " daddr"}} {
		v := n.Get(m.field).Str()
		if v == "" {
			continue
		}
		name, neg := splitNeg(v)
		if !c.aliasReady(name, "accept") || neg && c.aliasUnavailable(name) {
			none("it waits for alias " + name)
			return
		}
		c.ensureAlias(name)
		op := ""
		if neg {
			op = "!= "
		}
		match += fmt.Sprintf(" %s %s@l_%s_v%d", m.expr, op, name, f)
	}
	// Only what this row translated: its translation set its label (A-820). Without a number, it lets
	// nothing in rather than another row's traffic.
	label, ok := c.companionLabel(n)
	if !ok {
		none("it has no label number yet")
		return
	}
	match += " ct label == " + label
	key := "C" + n.ID
	name := "dnat-companion:" + ruleName(n)
	c.out.Log[key] = Meta{Kind: "implicit", RowID: n.ID, Name: name, From: p.From, To: p.To, Verdict: "accepted"}
	first := len(ch.Rules)
	var body []string
	if c.connlog {
		rec := fmt.Sprintf("log group %d prefix %q", LogGroup, key)
		c.implicit(p, ch, fmt.Sprintf("%s %s %s", FirstPacket, match, rec), "dnat-companion-record")
		body = append(body, FirstPacket+" "+rec)
	}
	acc := c.counter("c_"+n.ID+"_companion") + " accept"
	c.implicit(p, ch, match+" "+acc, "dnat-companion:"+n.ID)
	body = append(body, acc)
	// A forward to one address on an interface, protocols and ports alone folds into a map (A-819)
	if fd := c.companionFold(p, n, f, label, body); fd != nil && len(ch.Rules)-first == len(body) {
		for i := first; i < len(ch.Rules); i++ {
			ch.Rules[i].fold = fd
		}
	}
}

// companionFold is a companion row's fold, if its NAT row's match is one companionFoldable takes:
// an interface, positive protocols and destination ports, one address to translate to, nothing
// else, and no timeout policy on the pair, which would change its accept line.
func (c *compiler) companionFold(p fw.Pair, n schema.Row, fam int, label string, body []string) *foldable {
	if len(c.pairTimeouts[p]) > 0 {
		return nil
	}
	for _, field := range []string{"src-port", "src-address", "dst-address", "src-alias", "dst-alias", "dst-service", "src-service"} {
		if !n.Get(field).IsZero() {
			return nil
		}
	}
	iface, neg := splitNeg(n.Get("in-interface").Str())
	if neg || len(c.vmacs[iface]) > 0 {
		// A virtual MAC's macvlans stand for the interface (A-3173), and the fold names one: the row's
		// own lines, which match the group, stay.
		return nil
	}
	var protos, ports []string
	for _, it := range n.Get("protocol").Items() {
		if _, isNeg := splitNeg(it.Str()); isNeg {
			return nil
		}
		protos = append(protos, it.Str())
	}
	for _, it := range n.Get("dst-port").Items() {
		if _, isNeg := splitNeg(it.Str()); isNeg {
			return nil
		}
		ports = append(ports, it.Str())
	}
	return companionFoldable(PairChain(p), n.ID, fam, n.Get("to-addresses").Str(), iface, label, protos, ports, body)
}

// companionLabel is the label a NAT row with a companion sets where it translates, and its companion
// matches, if the row has its number yet.
func (c *compiler) companionLabel(r schema.Row) (string, bool) {
	if c.e == nil {
		return "", false
	}
	n, ok := c.e.ID(schema.PoolCompanionLabel, r.ID)
	if !ok || n == 0 {
		return "", false
	}
	return CompanionLabel(n), true
}

// CompanionLabel is a port forward's number from the companion-label pool as a conntrack label, as
// nft writes one: 1 to 128 are one bit each, n-1, and past that n-128 in binary with bit 127 as well,
// two bits or more, so no row's label is another's whatever the count (A-820). A companion compares
// the whole label (==), not a bit, and a connection is translated by one row, so it carries one row's.
func CompanionLabel(n uint32) string {
	if n >= 1 && n <= 128 {
		return strconv.Itoa(int(n - 1))
	}
	m := n - 128
	var bits []string
	for b := 0; b < 32; b++ {
		if m&(1<<b) != 0 {
			bits = append(bits, strconv.Itoa(b))
		}
	}
	return strings.Join(append(bits, "127"), " | ")
}

// translatesForCompanion says whether a NAT line is where a row with a companion translates, so it
// sets the row's label: its own line in nat_pre, not the hairpin's copy, whose traffic lands in
// another pair and which the companion's interface match never took.
func translatesForCompanion(r schema.Row, side, extra, tag string) bool {
	switch fw.Get(&fw.NAT, r, "action").Str() {
	case "dest-nat", "redirect", "netmap":
	default:
		return false
	}
	return side == "dst" && extra == "" && tag == "nat:"+r.ID && fw.Get(&fw.NAT, r, "companion-accept").Bool()
}

// compileNAT writes both NAT chains, each in list order.
func (c *compiler) compileNAT(pre, post *Chain) {
	for _, r := range c.c.Rows(fw.NATPath) {
		if c.off(fw.NATPath, r) {
			continue
		}
		switch fw.Get(&fw.NAT, r, "action").Str() {
		case "dest-nat", "redirect":
			c.natRule(r, pre, "dst", "")
			if fw.Get(&fw.NAT, r, "hairpin").Str() == "auto" {
				c.hairpin(r, pre, post)
			}
		case "source-nat", "masquerade":
			c.natRule(r, post, "src", "")
		case "netmap":
			if r.Get("src-address").IsZero() {
				c.natRule(r, pre, "dst", "")
			} else {
				c.natRule(r, post, "src", "")
			}
		case "nptv6":
			c.compileNPT(r, pre, post)
		case "no-nat":
			if r.Get("out-interface").IsZero() && r.Get("out-zone").IsZero() {
				c.natRule(r, pre, "none", "")
			}
			c.natRule(r, post, "none", "")
		}
	}
}

// NPTProxy is an nptv6 row with proxy-ndp: the box answers neighbour discovery on Iface for each
// address of Outside that a connection it translated uses (A-173), for Hold after the last one ends
// or, with Forever, until the row changes, and always for Always, the outside addresses of the
// hosts the row names (A-339).
type NPTProxy struct {
	Iface   string
	Inside  netip.Prefix
	Outside netip.Prefix
	Hold    time.Duration
	Forever bool
	Always  []netip.Addr
	// Max is the most outside addresses of this row held at once (A-2382): proxy-ndp-max.
	Max int
}

// Equal says two rows ask for the same entries.
func (p NPTProxy) Equal(o NPTProxy) bool {
	return p.Iface == o.Iface && p.Inside == o.Inside && p.Outside == o.Outside && p.Hold == o.Hold && p.Forever == o.Forever && p.Max == o.Max && slices.Equal(p.Always, o.Always)
}

// compileNPT is A-108's stateful prefix translation, both ways on out-interface: what leaves from the
// inside prefix takes the outside one, keeping each host's part, and what arrives for the outside
// prefix goes to the inside one. Replies follow their connection, as with any NAT.
func (c *compiler) compileNPT(r schema.Row, pre, post *Chain) {
	inS, outS := c.nptPrefixes(r)
	in, err1 := netip.ParsePrefix(inS)
	out, err2 := netip.ParsePrefix(outS)
	iface := r.Get("out-interface").Str()
	if (err1 != nil || err2 != nil) && (!r.Get("inside-pool").IsZero() || !r.Get("outside-pool").IsZero()) {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" isn't compiled: it waits for its pool to have a prefix")
		return
	}
	if err1 != nil || err2 != nil || iface == "" || !in.Addr().Is6() || in.Bits() != out.Bits() || in.Overlaps(out) {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" isn't compiled: its prefixes or interface aren't usable, which validation says")
		return
	}
	tag := "nat:" + r.ID
	c.natLine(r, post, expansion{fam: 6, text: fmt.Sprintf("%s ip6 saddr %s", c.ifMatch("oifname", iface, false), in)}, "src", "", tag)
	// The box's own addresses in the outside prefix stay its own, as they are when it's the WAN's link.
	c.natLine(r, pre, expansion{fam: 6, text: fmt.Sprintf("%s ip6 daddr %s fib daddr type != local", c.ifMatch("iifname", iface, false), out)}, "dst", "", tag)
	if fw.Get(&fw.NAT, r, "proxy-ndp").Bool() {
		p := NPTProxy{Iface: iface, Inside: in, Outside: out, Max: int(fw.Get(&fw.NAT, r, "proxy-ndp-max").Int())}
		if h := fw.Get(&fw.NAT, r, "proxy-ndp-hold"); h.IsWord("unlimited") {
			p.Forever = true
		} else if d, err := schema.ParseDuration(h.Str()); err == nil {
			p.Hold = d
		}
		for _, it := range r.Get("proxy-ndp-addresses").Items() {
			a, err := netip.ParseAddr(it.Str())
			switch {
			case err != nil:
			case out.Contains(a):
				p.Always = append(p.Always, a)
			case in.Contains(a):
				p.Always = append(p.Always, fw.MapPrefix(a, in, out))
			default:
				// Only with a pool on a side: validation refuses it where both prefixes are written.
				c.out.Notes = append(c.out.Notes, fmt.Sprintf("NAT rule %s doesn't answer for %s: it's in neither %s nor %s, the prefixes its pools hold now", ruleName(r), a, in, out))
			}
		}
		slices.SortFunc(p.Always, func(a, b netip.Addr) int { return a.Compare(b) })
		p.Always = slices.Compact(p.Always)
		c.out.NPTProxy = append(c.out.NPTProxy, p)
	}
}

func (c *compiler) nptStatement(r schema.Row, side string) string {
	in, out := c.nptPrefixes(r)
	if side == "src" {
		return fmt.Sprintf("snat ip6 prefix to ip6 saddr map { %s : %s }", in, out)
	}
	return fmt.Sprintf("dnat ip6 prefix to ip6 daddr map { %s : %s }", out, in)
}

func (c *compiler) natRecordKey(r schema.Row, side string) string { return side + r.ID }

func (c *compiler) natRule(r schema.Row, ch *Chain, side, extra string) {
	exps, skip := c.natExpand(r, side)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" isn't compiled: "+skip)
		return
	}
	tag := "nat:" + r.ID
	for _, e := range exps {
		c.natLine(r, ch, e, side, extra, tag)
	}
}

func (c *compiler) natExpand(r schema.Row, side string) ([]expansion, string) {
	return c.expand(&fw.NAT, r, "accept", true)
}

func (c *compiler) natLine(r schema.Row, ch *Chain, e expansion, side, extra, tag string) {
	action := fw.Get(&fw.NAT, r, "action").Str()
	stmt := ""
	if fw.Get(&fw.NAT, r, "counters").Bool() {
		stmt = c.counter(RowCounter(r.ID)) + " "
	}
	if fw.Get(&fw.NAT, r, "log").Bool() {
		prefix := r.Get("log-prefix").Str()
		if prefix == "" {
			prefix = "fw:nat:" + ruleName(r) + " "
		}
		stmt += c.logStmt(prefix) + " "
	}
	if c.connlog && action != "no-nat" {
		kind := "snat"
		if side == "dst" {
			kind = "dnat"
		}
		key := map[string]string{"snat": "s", "dnat": "d"}[kind] + r.ID
		if extra != "" {
			key += extra
		}
		c.out.Log[key] = Meta{Kind: kind, RowID: r.ID, Name: ruleName(r)}
		stmt += fmt.Sprintf("log group %d prefix %q ", LogGroup, key)
	}
	// Where a row with a companion translates, it labels the connection as its own, which is all its
	// companion lets in (A-820). Without a number yet it labels nothing, and its companion is left out.
	// The hairpin's own copy labels what it translates the same way, so its masquerade takes that and
	// nothing another row translated.
	if translatesForCompanion(r, side, extra, tag) || side == "dst" && extra == ":h" && tag == "nat:"+r.ID+":hairpin" {
		if label, ok := c.companionLabel(r); ok {
			stmt += "ct label set " + label + " "
		}
	}
	verdict := natStatement(r, e.fam)
	if action == "dest-nat" && r.Get("port-map").Str() != "" {
		verdict = c.portMapStatement(r)
	}
	if action == "nptv6" {
		verdict = c.nptStatement(r, side)
	}
	ch, e, split := c.splitRowChain(r, ch, e, tag)
	ch.add(e.text+" "+stmt+verdict, tag)
	if !split && (action == "dest-nat" || action == "redirect") && side == "dst" && extra == "" && tag == "nat:"+r.ID && r.Get("port-map").Str() == "" {
		ch.Rules[len(ch.Rules)-1].fold = natFoldable(r.ID, e.fam, e.text, stmt+verdict)
	}
	for _, l := range c.limitCountLines(r.ID, e.pre, e.text) {
		ch.add(l, tag+":limit-untracked")
	}
	c.out.Expansions[r.ID]++
}

// natFlags is A-110. The kernel keeps a source port unless it clashes, so static-port=yes is no flag,
// and no is random, which picks one every time: fully-random is the same on current kernels. persistent
// only means something with more than one address to choose from.
func natFlags(r schema.Row) string {
	var fl []string
	action := fw.Get(&fw.NAT, r, "action").Str()
	if (action == "source-nat" || action == "masquerade") && !fw.Get(&fw.NAT, r, "static-port").Bool() {
		fl = append(fl, "random")
	}
	if (action == "source-nat" || action == "dest-nat") && fw.Get(&fw.NAT, r, "persistent").Bool() && fw.ManyAddresses(r.Get("to-addresses").Str()) {
		fl = append(fl, "persistent")
	}
	if len(fl) == 0 {
		return ""
	}
	return " " + strings.Join(fl, ",")
}

// natTarget writes "address:port" for a target, with brackets on IPv6.
func natTarget(r schema.Row) string {
	to := r.Get("to-addresses").Str()
	port := fw.Get(&fw.NAT, r, "to-ports").Str()
	if port == "same" {
		port = ""
	}
	v6 := strings.Contains(to, ":")
	// A prefix is the range it covers, which is how nft takes one, and a port follows a range in
	// the same way on both families.
	if strings.Contains(to, "/") {
		if _, first, last, ok := schema.SplitAddrMatch(to); ok {
			to = first.String() + "-" + last.String()
		}
	}
	switch {
	case port == "":
		return to
	case v6 && !strings.ContainsAny(to, "/-"):
		return "[" + to + "]:" + port
	case v6:
		if _, first, last, ok := schema.SplitAddrMatch(to); ok {
			return "[" + first.String() + "]-[" + last.String() + "]:" + port
		}
		return to
	}
	return to + ":" + port
}

func natStatement(r schema.Row, fam int) string {
	word := "ip"
	if fw.Get(&fw.NAT, r, "family").Str() == "ipv6" || fam == 6 {
		word = "ip6"
	}
	switch fw.Get(&fw.NAT, r, "action").Str() {
	case "dest-nat":
		return "dnat " + word + " to " + natTarget(r) + natFlags(r)
	case "source-nat":
		return "snat " + word + " to " + natTarget(r) + natFlags(r)
	case "masquerade":
		p := fw.Get(&fw.NAT, r, "to-ports").Str()
		if p != "same" {
			return "masquerade to :" + p + natFlags(r)
		}
		return "masquerade" + natFlags(r)
	case "redirect":
		return "redirect to :" + fw.Get(&fw.NAT, r, "to-ports").Str() + natFlags(r)
	case "netmap":
		to := r.Get("to-addresses").Str()
		if src := r.Get("src-address").Items(); len(src) > 0 {
			return fmt.Sprintf("snat %s prefix to %s saddr map { %s : %s }", word, word, src[0].Str(), to)
		}
		dst := r.Get("dst-address").Items()
		if len(dst) > 0 {
			return fmt.Sprintf("dnat %s prefix to %s daddr map { %s : %s }", word, word, dst[0].Str(), to)
		}
	}
	return "accept"
}

// hairpin lets the inside reach a port forward on the public address. The copy matches the same
// destination from inside, and a source rewrite makes the reply come back this way, so the traffic
// appears as the inside zone with itself, and A -> A must allow it (W-FW-13).
func (c *compiler) hairpin(r schema.Row, pre, post *Chain) {
	route := c.in.Route
	if route == nil {
		route = fw.ConfigRoute(c.c)
	}
	p, ok := fw.CompanionPair(c.c, r, route)
	if !ok || p.To == "self" {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" has no hairpin: its inside zone can't be worked out")
		return
	}
	inside := p.To
	copyRow := r.With("in-interface", schema.Value{}).With("in-zone", schema.Value{})
	exps, skip := c.expand(&fw.NAT, copyRow, "accept", true)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" has no hairpin: "+skip)
		return
	}
	for _, e := range exps {
		text := "iifname @z_" + inside + " " + e.text
		if r.Get("dst-address").IsZero() && r.Get("dst-alias").IsZero() && r.Get("dst-interface").IsZero() {
			// Nothing says it was for the public address but that it's for this box.
			text += " fib daddr type local"
		}
		c.natLine(r, pre, expansion{fam: e.fam, text: text}, "dst", ":h", "nat:"+r.ID+":hairpin")
	}
	key := "s" + r.ID + ":h"
	c.out.Log[key] = Meta{Kind: "snat", RowID: r.ID, Name: ruleName(r) + ":hairpin"}
	log := ""
	if c.connlog {
		log = fmt.Sprintf("log group %d prefix %q ", LogGroup, key)
	}
	// Only what this row's hairpin line translated: it set the row's label. A row's masquerade that
	// matched every translated connection inside the zone rewrote other rows' sources and logged them
	// as this row's. With no label number yet nothing is masqueraded, and the note says so.
	label, ok := c.companionLabel(r)
	if !ok {
		c.out.Notes = append(c.out.Notes, "NAT rule "+ruleName(r)+" has no hairpin masquerade yet: it has no label number")
		return
	}
	post.add(fmt.Sprintf("ct status dnat ct label == %s iifname @z_%s oifname @z_%s %smasquerade", label, inside, inside, log), "nat:"+r.ID+":hairpin-src")
}

// mangleStatement is what a row does, on a family.
func (c *compiler) mangleStatement(r schema.Row, fam int) (stmt, markName, markKind string, ok bool) {
	setMark := func(field string, pool schema.PoolName, expr string, mask uint32, kind string) (string, string, string, bool) {
		n := r.Get(field).Str()
		val := uint32(0)
		if n != "no-mark" {
			id, have := c.e.ID(pool, schema.NamedOwner(n))
			if !have {
				return "", "", "", false
			}
			val = schema.Pools[pool].Encode(id)
		}
		return fmt.Sprintf("%s set %s & %s | %s", expr, expr, hex32(^mask), hex32(val)), n, kind, true
	}
	word := famWord(fam)
	switch fw.Get(&fw.Mangle, r, "action").Str() {
	case "mark-packet":
		return setMark("new-packet-mark", schema.PoolPacketMark, "meta mark", fw.PacketMask, "packet")
	case "mark-routing":
		return setMark("new-routing-mark", schema.PoolRoutingMark, "meta mark", fw.RouteMask, "routing")
	case "mark-connection":
		return setMark("new-connection-mark", schema.PoolConnMark, "ct mark", fw.CTConnMask, "connection")
	case "mark-tin":
		// The mark's tin field, which CAKE reads with fwmark=tin-mark (settings/qos.md).
		const tinMask = 0x00f00000
		return fmt.Sprintf("meta mark set meta mark & %s | %s", hex32(^uint32(tinMask)), hex32(uint32(r.Get("new-tin").Int())<<20)), "", "", true
	case "restore-mark":
		return fmt.Sprintf("meta mark set meta mark & %s | ct mark & %s", hex32(^fw.PacketMask), hex32(fw.CTConnMask)), "", "", true
	case "save-mark":
		return fmt.Sprintf("ct mark set ct mark & %s | meta mark & %s", hex32(^fw.CTConnMask), hex32(fw.PacketMask)), "", "", true
	case "change-dscp":
		return word + " dscp set " + r.Get("new-dscp").Str(), "", "", true
	case "change-ttl":
		return "ip ttl set " + relative("ip ttl", r.Get("new-ttl").Str()), "", "", true
	case "change-hop-limit":
		if fam == 4 {
			return "", "", "", true // a hop limit is IPv6's
		}
		return "ip6 hoplimit set " + relative("ip6 hoplimit", r.Get("new-hop-limit").Str()), "", "", true
	case "set-priority", "clear-df":
		return "", "", "", true // what mangleExtras writes is all of it
	}
	return "", "", "", false
}

// mangleExtras is set-priority and clear-df, which a row does as its action or beside another.
// Clearing do-not-fragment is IPv4's: IPv6 routers never fragment.
func mangleExtras(r schema.Row, fam int) string {
	var out []string
	if v := r.Get("set-priority"); !v.IsZero() {
		out = append(out, fmt.Sprintf("meta priority set %x:%x", v.Int()>>16, v.Int()&0xffff))
	}
	if (fw.Get(&fw.Mangle, r, "clear-df").Bool() || fw.Get(&fw.Mangle, r, "action").Str() == "clear-df") && fam == 4 {
		out = append(out, "ip frag-off set ip frag-off & 0xbfff")
	}
	return strings.Join(out, " ")
}

func relative(expr, v string) string {
	switch {
	case strings.HasPrefix(v, "set:"):
		return strings.TrimPrefix(v, "set:")
	case v == "increment":
		return expr + " + 1"
	}
	return expr + " - 1"
}

const synOrSynAck = "tcp flags & (syn | rst) == syn"

func (c *compiler) compileMangleRows(chains map[string]*Chain) error {
	// The return path runs last in these two, and a row that stops a base chain would stop that too.
	// So when one could, the rows run in a chain of their own, where stopping means returning.
	if len(c.in.Return) > 0 {
		for _, chain := range []string{"prerouting", "output"} {
			stops := false
			for _, r := range c.c.Rows(fw.ManglePath) {
				if !c.off(fw.ManglePath, r) && fw.Get(&fw.Mangle, r, "chain").Str() == chain && !fw.Get(&fw.Mangle, r, "passthrough").Bool() {
					stops = true
				}
			}
			if !stops {
				continue
			}
			base := chains[chain]
			rows := c.chain(base.Name+"_rows", "")
			base.add("jump "+rows.Name, "implicit:mangle-rows")
			chains[chain] = rows
			c.ownRows[chain] = true
		}
	}
	for _, r := range c.c.Rows(fw.ManglePath) {
		if c.off(fw.ManglePath, r) {
			continue
		}
		chain := fw.Get(&fw.Mangle, r, "chain").Str()
		ch := chains[chain]
		if ch == nil {
			// chain is required and validation refuses a row without it; a compile that gets here first says so.
			return fmt.Errorf("mangle row %s has no valid chain (%q)", ruleName(r), chain)
		}
		action := fw.Get(&fw.Mangle, r, "action").Str()
		if action == "change-mss" {
			c.mangleClamp(r, ch, chain)
			continue
		}
		c.mangleChange(r, ch, chain)
	}
	return nil
}

func (c *compiler) passthrough(r schema.Row, chain string) string {
	if fw.Get(&fw.Mangle, r, "passthrough").Bool() {
		return ""
	}
	if c.ownRows[chain] {
		return " return"
	}
	return " accept"
}

// mangleLogKey is the prefix a mangle row logs with, before and after its change.
func (c *compiler) mangleKeys(r schema.Row, name, markName, markKind string) (string, string) {
	key := "m" + r.ID
	c.out.Log[key+" b"] = Meta{Kind: "mangle", RowID: r.ID, Name: name, Mark: markName, MarkKind: markKind}
	c.out.Log[key+" a"] = Meta{Kind: "mangle", RowID: r.ID, Name: name, Mark: markName, MarkKind: markKind}
	return key + " b", key + " a"
}

func (c *compiler) mangleChange(r schema.Row, ch *Chain, chain string) {
	action := fw.Get(&fw.Mangle, r, "action").Str()
	exps, skip := c.expand(&fw.Mangle, r, "mangle", true)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "mangle row "+ruleName(r)+" isn't compiled: "+skip)
		return
	}
	tag := "mangle:" + r.ID
	for _, e := range exps {
		fams := []int{e.fam}
		if e.fam == 0 && (action == "change-dscp") {
			fams = []int{4, 6} // DSCP is written per family
		}
		if e.fam == 0 && action == "change-ttl" {
			fams = []int{4}
		}
		if e.fam == 0 && action == "change-hop-limit" {
			fams = []int{6}
		}
		if e.fam == 0 && action == "clear-df" {
			fams = []int{4}
		} else if e.fam == 0 && fw.Get(&fw.Mangle, r, "clear-df").Bool() {
			// Clearing do-not-fragment is written for IPv4 alone, so an action with no family of its own
			// gets a line for each. change-ttl's line is IPv4's and already has it; a
			// change-hop-limit row gets an IPv4 line holding the clear alone, as mangleStatement writes
			// no hop limit for it there.
			switch action {
			case "change-hop-limit":
				fams = []int{6, 4}
			case "change-ttl":
			default:
				fams = []int{4, 6}
			}
		}
		for _, fam := range fams {
			text := e.text
			if e.fam == 0 && fam != 0 {
				text = familyGuard(text, fam)
			}
			stmt, mark, kind, ok := c.mangleStatement(r, fam)
			if !ok {
				c.out.Notes = append(c.out.Notes, "mangle row "+ruleName(r)+" isn't compiled: its mark has no number yet")
				continue
			}
			stmt = strings.TrimSpace(stmt + " " + mangleExtras(r, fam))
			if stmt == "" {
				continue
			}
			counter := ""
			if fw.Get(&fw.Mangle, r, "counters").Bool() {
				counter = c.counter(RowCounter(r.ID)) + " "
			}
			pass := c.passthrough(r, chain)
			pre := e.pre
			if e.fam == 0 && fam != 0 {
				pre = familyGuard(pre, fam)
			}
			tch, me, _ := c.splitRowChain(r, ch, expansion{fam: e.fam, text: text, pre: pre}, tag)
			text, pre = me.text, me.pre
			if c.connlog && c.manglelog && chain != "raw-prerouting" {
				// Only a connection's first packet logs, around its change (A-754). A flow with no reply
				// yet stays new for every packet, so its later packets are told apart by confirmed and
				// just get the change, as does everything not new, untracked included. Three lines, each
				// packet matching one, so a passthrough row changes a packet once.
				b, a := c.mangleKeys(r, ruleName(r), mark, kind)
				// The row's match is tested once (A-773): every packet walks every mangle row, and the
				// three lines each repeated it. The match goes to a chain of the row's own holding them.
				// A row that stops the rows (accept, or return in a chain of rows) is gone to, so its
				// verdict does what it did in place; a passthrough row is jumped to, so the next row runs.
				verb := "jump"
				if pass != "" {
					verb = "goto"
				}
				sub := MangleChain(r.ID, chain, fam)
				if _, ok := c.chains[sub]; !ok {
					sc := c.chain(sub, "")
					sc.add(fmt.Sprintf("%s %slog group %d prefix %q %s log group %d prefix %q%s", FirstPacket, counter, LogGroup, b, stmt, LogGroup, a, pass), tag+":first")
					sc.add(fmt.Sprintf("ct state new ct status confirmed %s%s%s", counter, stmt, pass), tag+":later")
					sc.add(fmt.Sprintf("ct state != new %s%s%s", counter, stmt, pass), tag)
				}
				tch.add(fmt.Sprintf("%s %s %s", text, verb, sub), tag+":match")
			} else {
				tch.add(fmt.Sprintf("%s %s%s%s", text, counter, stmt, pass), tag)
			}
			for _, l := range c.limitCountLines(r.ID, pre, me.text) {
				tch.add(l, tag+":limit-untracked")
			}
			c.out.Expansions[r.ID]++
		}
	}
}

// mangleClamp is a change-mss row: its own matches, or both directions of clamp-interface.
func (c *compiler) mangleClamp(r schema.Row, ch *Chain, chain string) {
	exps, skip := c.expand(&fw.Mangle, r, "mangle", true)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "mangle row "+ruleName(r)+" isn't compiled: "+skip)
		return
	}
	tag := "mangle:" + r.ID
	mss := fw.Get(&fw.Mangle, r, "new-mss")
	counter := ""
	if fw.Get(&fw.Mangle, r, "counters").Bool() {
		counter = c.counter(RowCounter(r.ID)) + " "
	}
	pass := c.passthrough(r, chain)
	value := ""
	if !mss.IsWord("clamp-to-pmtu") {
		value = strconv.FormatInt(mss.Int(), 10)
	}
	iface := r.Get("clamp-interface").Str()
	name := ruleName(r)
	for _, e := range exps {
		if iface == "" {
			v := value
			if v == "" {
				v = "rt mtu"
			}
			c.clampLine(ch, r, name, e.text, v, counter, pass, tag)
			continue
		}
		c.clampBoth(ch, r, name, iface, e.text, value, counter, pass, tag, chain == "forward")
	}
}

func (c *compiler) clampLine(ch *Chain, r schema.Row, name, text, value, counter, pass, tag string) {
	log1, log2 := "", ""
	if c.connlog && c.manglelog {
		b, a := c.mangleKeys(r, name, "", "")
		log1 = fmt.Sprintf("log group %d prefix %q ", LogGroup, b)
		log2 = fmt.Sprintf(" log group %d prefix %q", LogGroup, a)
	}
	ch.add(fmt.Sprintf("%s meta l4proto tcp %s %s%stcp option maxseg size set %s%s%s", text, synOrSynAck, counter, log1, value, log2, pass), tag)
	c.out.Expansions[r.ID]++
}

// clampBoth is D-71: what leaves by an interface takes the route's MTU, and what arrives on it the
// interface's own, as no route can be relied on under policy routing.
func (c *compiler) clampBoth(ch *Chain, r schema.Row, name, iface, text, value, counter, pass, tag string, arriving bool) {
	out := value
	if out == "" {
		out = "rt mtu"
	}
	c.clampLine(ch, r, name, strings.TrimSpace(c.ifMatch("oifname", iface, false)+" "+text), out, counter, pass, tag)
	if !arriving {
		return
	}
	if value != "" {
		c.clampLine(ch, r, name, strings.TrimSpace(c.ifMatch("iifname", iface, false)+" "+text), value, counter, pass, tag)
		return
	}
	mtu := 0
	if c.in.MTU != nil {
		mtu = c.in.MTU(iface)
	}
	if mtu <= 0 {
		c.out.Notes = append(c.out.Notes, name+" can't clamp what arrives on "+iface+" until it exists")
		return
	}
	c.clampLine(ch, r, name, strings.TrimSpace("meta nfproto ipv4 "+c.ifMatch("iifname", iface, false)+" "+text), strconv.Itoa(mtu-40), counter, pass, tag)
	c.clampLine(ch, r, name, strings.TrimSpace("meta nfproto ipv6 "+c.ifMatch("iifname", iface, false)+" "+text), strconv.Itoa(mtu-60), counter, pass, tag)
}

// tunnelClamps are the one-line setting on an interface: a visible mangle row of its own.
func (c *compiler) compileTunnelClamps(fwd, out *Chain) {
	for _, path := range []string{"/interface/wireguard", "/interface/gre", "/interface/ipip", "/interface/sit", "/interface/vxlan", "/interface/pppoe-client", "/interface/l2tp-client"} {
		o := c.e.Registry.Object(path)
		if o == nil || o.Field("mss-clamp") == nil {
			continue
		}
		for _, r := range c.c.Rows(path) {
			if c.off(path, r) {
				continue
			}
			v := fw.Get(o, r, "mss-clamp")
			if v.IsZero() || v.IsWord("none") {
				continue
			}
			name := r.Get("name").Str()
			value := ""
			if !v.IsWord("pmtu") {
				value = strconv.FormatInt(v.Int(), 10)
			}
			tag := "implicit:mss-clamp:" + name
			row := schema.NewRow(r.ID, "")
			counter := c.counter("c_clamp_"+r.ID) + " "
			c.clampBoth(fwd, row, "mss-clamp:"+name, name, "", value, counter, "", tag, true)
			c.clampBoth(out, row, "mss-clamp:"+name, name, "", value, counter, "", tag, false)
		}
	}
}

// compileReturn is D-74: the connection remembers its interface, and replies are marked to go back
// out of it. It's the last thing in the chain, so nothing an operator wrote can move a reply.
func (c *compiler) compileReturn(pre, out *Chain) {
	if len(c.in.Return) == 0 {
		return
	}
	var preItems, outItems []string
	for _, ret := range c.in.Return {
		slot := schema.Pools[schema.PoolReturn].Encode(ret.Slot)
		pre.add(fmt.Sprintf("ct state new %s ct mark set ct mark & %s | %s", c.ifMatch("iifname", ret.Iface, false), hex32(^fw.CTReturnMask), hex32(slot)), "implicit:return-path:"+ret.Iface)
		name := ret.Iface
		mark := fmt.Sprintf("meta mark set meta mark & %s | %s", hex32(^fw.RouteMask), hex32(ret.Route))
		toPre := c.chain("to_"+name, "")
		toPre.add(mark, "implicit:return-path:"+ret.Iface)
		// A reply that can't go back the way it came is dropped by its table's blackhole, after
		// routing, where nothing here would see it. So it's counted before.
		toPre.add(fmt.Sprintf("fib daddr . mark oif missing %s", c.counter("return_dropped_"+name)), "implicit:return-dropped:"+ret.Iface)
		toOut := c.chain("to_"+name+"_o", "")
		toOut.add(mark, "implicit:return-path:"+ret.Iface)
		// On IPv4, an error this box makes, such as too big for the next hop, took its source from the
		// route it first had, which is another WAN's address, and that WAN's ISP would be the only one
		// to take it. So it goes out with this WAN's own address, or it's dropped by this one's. IPv6
		// comes out right with no help, which TestICMPErrorsFollowTheConnection reads from a capture.
		if ret.Addr4 != "" {
			toOut.add(fmt.Sprintf("ct state related meta nfproto ipv4 icmp type { destination-unreachable, time-exceeded, parameter-problem } ip saddr != %s ip saddr set %s", ret.Addr4, ret.Addr4), "implicit:return-source:"+ret.Iface)
		}
		preItems = append(preItems, fmt.Sprintf("%s : jump to_%s", hex32(slot), name))
		outItems = append(outItems, fmt.Sprintf("%s : jump to_%s_o", hex32(slot), name))
	}
	pre.add(fmt.Sprintf("ct direction reply ct mark & %s vmap { %s }", hex32(fw.CTReturnMask), strings.Join(preItems, ", ")), "implicit:return-path")
	out.add(fmt.Sprintf("ct direction reply ct mark & %s vmap { %s }", hex32(fw.CTReturnMask), strings.Join(outItems, ", ")), "implicit:return-path")
}

// nptPrefixes is an nptv6 row's prefixes as the effective config has them: written in config, or
// put there by the dynamic layer from inside-pool and outside-pool, which follow the pool.
func (c *compiler) nptPrefixes(r schema.Row) (string, string) {
	if er, ok := c.e.Row(fw.NATPath, r.ID); ok {
		return er.Get("inside-prefix").Str(), er.Get("outside-prefix").Str()
	}
	return r.Get("inside-prefix").Str(), r.Get("outside-prefix").Str()
}
