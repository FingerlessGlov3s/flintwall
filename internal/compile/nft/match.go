package nft

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// expansion is one nft rule's matches. fam is 4 or 6, or 0 for a rule that needs neither.
type expansion struct {
	fam  int
	text string
	pre  string // the text without what changes state each time it's looked at
}

// aliasReady says a rule of this action can use an alias now. An alias with no data can only make a
// rule deny more (D-38): a deny rule treats it as matching everything, and other rules as nothing.
func (c *compiler) aliasReady(name, action string) bool {
	if c.in.Alias == nil {
		return true
	}
	st := c.in.Alias(name)
	return !st.Unavailable || st.Partial || action == "drop" || action == "reject"
}

func (c *compiler) aliasUnavailable(name string) bool {
	return c.in.Alias != nil && c.in.Alias(name).Unavailable
}

// noteUnresolved says, for a rule's status, which way the rule went for an alias's hostnames that have
// no answer and none kept (A-2100). Nothing is said for an alias whose missing data isn't a hostname.
func (c *compiler) noteUnresolved(id, name string, st AliasState, deny, neg, nothing bool) {
	if len(st.Unresolved) == 0 {
		return
	}
	note := UnresolvedNote(name, st, deny, neg, nothing)
	if !slices.Contains(c.out.Unresolved[id], note) {
		c.out.Unresolved[id] = append(c.out.Unresolved[id], note)
	}
}

// UnresolvedNote says in words which way a rule went for an alias's hostnames with no answer, for the
// rule's status and the simulator. nothing says the deny left them out (unresolved-hostname=match-nothing).
func UnresolvedNote(name string, st AliasState, deny, neg, nothing bool) string {
	var how string
	switch {
	case nothing:
		how = "so this rule matches nothing for them (unresolved-hostname=match-nothing)"
	case deny && !st.HostsOnly:
		how = "and the alias lacks other outside data too, so this rule denies every address in its place until it is all here"
	case deny && neg:
		how = "and the alias is negated, so this rule denies every address in its place until they answer, whatever unresolved-hostname says"
	case deny:
		how = "so this rule denies every address in their place until they answer (unresolved-hostname=match-everything)"
	case neg:
		how = "and the alias is negated, so this rule matches nothing until they answer"
	default:
		how = "so this rule matches nothing for them until they answer"
	}
	return "alias " + name + ": " + strings.Join(st.Unresolved, ", ") + " has no answer yet, " + how
}

// ensureAlias declares an alias's sets, as they only exist for what something references.
func (c *compiler) ensureAlias(name string) {
	c.addSet(&Set{Name: "l_" + name + "_v4", Type: "ipv4_addr", Flags: "interval", Alias: name, Family: 4})
	c.addSet(&Set{Name: "l_" + name + "_v6", Type: "ipv6_addr", Flags: "interval", Alias: name, Family: 6})
	if c.targets[name] {
		c.ensureDyn(name)
	}
}

// ensureDyn declares what a packet path adds to (P3): separate, as an interval set can't take that.
func (c *compiler) ensureDyn(name string) {
	c.addSet(&Set{Name: "ld_" + name + "_v4", Type: "ipv4_addr", Flags: "dynamic, timeout", Dyn: true})
	c.addSet(&Set{Name: "ld_" + name + "_v6", Type: "ipv6_addr", Flags: "dynamic, timeout", Dyn: true})
}

func splitNeg(s string) (string, bool) {
	if strings.HasPrefix(s, "!") {
		return s[1:], true
	}
	return s, false
}

// addrParts sorts a list's items into what suits a family. otherPos says the list names addresses of
// the other family, so it's narrowed to that one.
func addrParts(items []schema.Value, fam int) (pos, neg []string, otherPos bool) {
	for _, it := range items {
		n, first, _, ok := schema.SplitAddrMatch(it.Str())
		if !ok {
			continue
		}
		f := 6
		if first.Is4() {
			f = 4
		}
		if f != fam {
			otherPos = otherPos || !n
			continue
		}
		s := strings.TrimPrefix(it.Str(), "!")
		if n {
			neg = append(neg, s)
		} else {
			pos = append(pos, s)
		}
	}
	return pos, neg, otherPos
}

// l4protoNumbers are the protocol names nft doesn't know itself: it looks them up in the C library's
// table, and Alpine's musl has its own, with no vrrp or l2tp at all and ipip as 94, not the 4 that
// Linux's ipip tunnels carry (read with nft -c and nft -nn on the lab, nftables 1.1.6). Those go to
// nft as numbers. The names nft parses as its own keywords (tcp, udp, icmp, ipv6-icmp, sctp,
// udplite, dccp) stay names.
var l4protoNumbers = map[string]string{"gre": "47", "esp": "50", "ah": "51", "ipip": "4", "ipv6": "41", "ospf": "89", "vrrp": "112", "pim": "103", "igmp": "2", "l2tp": "115"}

// l4proto is a protocol as nft takes it, whatever the C library's table holds.
func l4proto(p string) string {
	if n, ok := l4protoNumbers[p]; ok {
		return n
	}
	return p
}

// L4Proto is a protocol as nft takes it, for text written outside the compiler (a trace).
func L4Proto(p string) string { return l4proto(p) }

// l4protos is a list of them, each once: a name and its number in one list is one protocol.
func l4protos(ps []string) []string {
	var out []string
	for _, p := range ps {
		if q := l4proto(p); !slices.Contains(out, q) {
			out = append(out, q)
		}
	}
	return out
}

// mergeOverlapping makes a list of addresses, prefixes and ranges fit one anonymous interval set: nft
// refuses a set with one item inside another, and says so of the whole table (A-1782). A list with no
// overlap is returned as it is, in its order; one with an overlap is merged into the ranges it covers,
// in order. An item that is not an address is left to nft, as before.
func mergeOverlapping(items []string) []string {
	rs := make([]Range, 0, len(items))
	for _, it := range items {
		r, ok := ParseRange(strings.TrimPrefix(it, "!"))
		if !ok {
			return items
		}
		rs = append(rs, r)
	}
	sorted := slices.Clone(rs)
	slices.SortFunc(sorted, func(a, b Range) int { return a.First.Compare(b.First) })
	overlap := false
	for i := 1; i < len(sorted); i++ {
		if sorted[i].First.Compare(sorted[i-1].Last) <= 0 {
			overlap = true
		}
	}
	if !overlap {
		return items
	}
	var out []string
	for _, r := range Canonical(rs) {
		out = append(out, r.Text())
	}
	return out
}

func setText(items []string) string {
	if len(items) == 1 {
		return items[0]
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

func famWord(fam int) string {
	if fam == 6 {
		return "ip6"
	}
	return "ip"
}

// addrMatch builds the match for an address list on a family. ok is false if it can't apply. A list
// naming only the other family's addresses narrows the rule to that family. One that only negates
// the other family's says nothing about this family: a deny applies to all of it, and anything else
// stays narrow, so it can only deny more (D-38).
func addrMatch(prefix string, items []schema.Value, fam int, deny bool) (string, bool) {
	if len(items) == 0 {
		return "", true
	}
	pos, neg, otherPos := addrParts(items, fam)
	if len(pos) == 0 {
		if otherPos {
			return "", false
		}
		if len(neg) == 0 {
			return "", deny
		}
	}
	pos, neg = mergeOverlapping(pos), mergeOverlapping(neg)
	out := ""
	if len(pos) > 0 {
		out = prefix + " " + setText(pos)
	}
	if len(neg) > 0 {
		out = strings.TrimSpace(out + " " + prefix + " != " + setText(neg))
	}
	return out, true
}

// alternatives builds several versions of one rule, for what a single expression can't say.
type builder struct {
	texts []string
}

func (b *builder) add(s string) {
	if s == "" {
		return
	}
	for i := range b.texts {
		b.texts[i] = strings.TrimSpace(b.texts[i] + " " + s)
	}
}

func (b *builder) fork(alts []string) {
	var out []string
	for _, t := range b.texts {
		for _, a := range alts {
			out = append(out, strings.TrimSpace(t+" "+a))
		}
	}
	b.texts = out
}

// expand compiles a row's matches into its nft rules, one per family where a match needs that.
// skip says why it can't compile at all, such as an alias with no data on an accept rule.
func (c *compiler) expand(o *schema.Object, r schema.Row, action string, withZones bool) (exps []expansion, skip string) {
	famWanted := fw.Get(o, r, "family").Str()
	fams := []int{4, 6}
	switch famWanted {
	case "ipv4":
		fams = []int{4}
	case "ipv6":
		fams = []int{6}
	}
	byFam := map[int][]string{}
	var skipped string
	for _, fam := range fams {
		texts, why := c.expandFam(o, r, action, withZones, fam)
		if why != "" {
			skipped = why
			continue
		}
		byFam[fam] = texts
	}
	if len(byFam) == 0 {
		if skipped == "" {
			skipped = "no family can match"
		}
		return nil, skipped
	}
	// The same text on both families needs one rule, with no family in it.
	if a, ok4 := byFam[4]; ok4 {
		if b, ok6 := byFam[6]; ok6 && slices.Equal(a, b) {
			for _, t := range a {
				exps = append(exps, newExpansion(0, t))
			}
			return exps, ""
		}
	}
	for _, fam := range []int{4, 6} {
		for _, t := range byFam[fam] {
			t = familyGuard(t, fam)
			exps = append(exps, newExpansion(fam, t))
		}
	}
	return exps, ""
}

// familyGuard adds a family match to a rule whose text doesn't already fix one.
func familyGuard(t string, fam int) string {
	fixed := []string{"ip saddr", "ip daddr", "ip dscp", "icmp type", "icmp code", "ct original ip "}
	nf := "meta nfproto ipv4 "
	if fam == 6 {
		fixed = []string{"ip6 saddr", "ip6 daddr", "ip6 dscp", "icmpv6 type", "icmpv6 code", "ct original ip6 "}
		nf = "meta nfproto ipv6 "
	}
	for _, f := range fixed {
		if strings.Contains(t, f) {
			return t
		}
	}
	return nf + t
}

var icmpNameOnly = func(s string) bool { return s != "" && (s[0] < '0' || s[0] > '9') }

func (c *compiler) expandFam(o *schema.Object, r schema.Row, action string, withZones bool, fam int) ([]string, string) {
	b := &builder{texts: []string{""}}
	fp := famWord(fam)
	deny := action == "drop" || action == "reject"
	// Interface and zone first: it's the cheapest thing to look at.
	if s := r.Get("in-interface").Str(); s != "" {
		n, neg := splitNeg(s)
		b.add(c.ifMatch("iifname", n, neg))
	}
	if s := r.Get("out-interface").Str(); s != "" {
		n, neg := splitNeg(s)
		b.add(c.ifMatch("oifname", n, neg))
	}
	if withZones {
		b.add(c.zoneMatch("iifname", r.Get("in-zone").Items()))
		b.add(c.zoneMatch("oifname", r.Get("out-zone").Items()))
	}
	for _, m := range []struct{ field, prefix string }{
		{"src-address", fp + " saddr"}, {"dst-address", fp + " daddr"}, {"orig-dst-address", "ct original " + fp + " daddr"},
	} {
		text, ok := addrMatch(m.prefix, r.Get(m.field).Items(), fam, deny)
		if !ok {
			return nil, m.field + " has nothing of this family"
		}
		b.add(text)
	}
	for _, m := range []struct{ field, dir string }{{"src-alias", "saddr"}, {"dst-alias", "daddr"}} {
		v := r.Get(m.field).Str()
		if v == "" {
			continue
		}
		name, neg := splitNeg(v)
		if c.in.Alias != nil && c.in.Alias(name).Disabled {
			return nil, "alias " + name + " is disabled, so this rule stops matching"
		}
		if c.aliasUnavailable(name) {
			st := c.in.Alias(name)
			// A-2100: when all the alias lacks is hostnames with no answer and none kept, a deny does what
			// the rule's unresolved-hostname says: by default the names match nothing, and the rule uses
			// what the alias has (maybe nothing). Negated, it stays on the safe side whatever the setting.
			nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, "unresolved-hostname").Str() != "match-everything"
			if o == &fw.Rule {
				c.noteUnresolved(r.ID, name, st, deny, neg, nothing)
			}
			switch {
			case nothing:
			case deny:
				continue // matches everything, and the rule's other matches decide (D-38)
			case neg || !st.Partial:
				// A negated alias missing data would let through what the missing part excludes.
				return nil, "alias " + name + " has no data yet, so this rule can't match anything"
			}
		}
		c.ensureAlias(name)
		op := ""
		if neg {
			op = "!= "
		}
		set := fmt.Sprintf("@l_%s_v%d", name, fam)
		if c.targets[name] {
			dyn := fmt.Sprintf("@ld_%s_v%d", name, fam)
			c.ensureDyn(name)
			if neg {
				b.add(fmt.Sprintf("%s %s != %s %s %s != %s", fp, m.dir, set, fp, m.dir, dyn))
			} else {
				b.fork([]string{fmt.Sprintf("%s %s %s", fp, m.dir, set), fmt.Sprintf("%s %s %s", fp, m.dir, dyn)})
			}
			continue
		}
		b.add(fmt.Sprintf("%s %s %s%s", fp, m.dir, op, set))
	}
	if t := r.Get("dst-address-type").Str(); t != "" {
		b.add("fib daddr type " + t)
	}
	if n := r.Get("dst-interface").Str(); n != "" {
		set := fmt.Sprintf("d_%s_v%d", n, fam)
		typ := "ipv4_addr"
		if fam == 6 {
			typ = "ipv6_addr"
		}
		c.addSet(&Set{Name: set, Type: typ, Flags: "interval", Alias: "=" + n, Family: fam})
		b.add(fmt.Sprintf("%s daddr @%s", fp, set))
	}
	var protoNames []string
	var protoNeg []string
	anyPos := false
	for _, it := range r.Get("protocol").Items() {
		p, neg := splitNeg(it.Str())
		anyPos = anyPos || !neg
		if p == "icmp" && fam == 6 {
			p = "ipv6-icmp"
		}
		// A protocol of the other family: nothing here can be it, or everything here isn't it.
		if otherFamilyProto(p, fam) {
			continue
		}
		if neg {
			protoNeg = append(protoNeg, p)
		} else {
			protoNames = append(protoNames, p)
		}
	}
	if anyPos && len(protoNames) == 0 {
		return nil, "no protocol here suits this family"
	}
	if len(protoNames) > 0 {
		b.add("meta l4proto " + setText(l4protos(protoNames)))
	}
	if len(protoNeg) > 0 {
		b.add("meta l4proto != " + setText(l4protos(protoNeg)))
	}
	c.ports(b, "th sport", r.Get("src-port").Items())
	c.ports(b, "th dport", r.Get("dst-port").Items())
	for _, d := range []struct{ field, dir string }{{"dst-service", "dport"}, {"src-service", "sport"}} {
		if why := c.servicesMatch(b, r.Get(d.field).Items(), d.dir, fam); why != "" {
			return nil, why
		}
	}
	if why := c.portMapMatch(b, o, r, fam); why != "" {
		return nil, why
	}
	if s := r.Get("src-mac-address").Str(); s != "" {
		n, neg := splitNeg(s)
		op := ""
		if neg {
			op = "!= "
		}
		b.add("ether saddr " + op + strings.ToLower(n))
	}
	if d := r.Get("dscp"); !d.IsZero() {
		b.add(fmt.Sprintf("%s dscp %d", fp, d.Int()))
	}
	if items := r.Get("tcp-flags").Items(); len(items) > 0 {
		var mask, want []string
		for _, it := range items {
			n, neg := splitNeg(it.Str())
			mask = append(mask, n)
			if !neg {
				want = append(want, n)
			}
		}
		val := "0x0"
		if len(want) > 0 {
			val = strings.Join(want, " | ")
		}
		b.add(fmt.Sprintf("tcp flags & (%s) == %s", strings.Join(mask, " | "), val))
	}
	if s := r.Get("tcp-mss").Str(); s != "" {
		n, neg := splitNeg(s)
		op := ""
		if neg {
			op = "!= "
		}
		b.add("tcp option maxseg size " + op + n)
	}
	if why := icmpMatch(b, r.Get("icmp-type").Items(), fam); why != "" {
		return nil, why
	}
	for _, m := range []struct {
		field string
		pool  schema.PoolName
		expr  string
		mask  uint32
	}{
		{"packet-mark", schema.PoolPacketMark, "meta mark", fw.PacketMask},
		{"routing-mark", schema.PoolRoutingMark, "meta mark", fw.RouteMask},
		{"connection-mark", schema.PoolConnMark, "ct mark", fw.CTConnMask},
	} {
		s := r.Get(m.field).Str()
		if s == "" {
			continue
		}
		n, neg := splitNeg(s)
		op := "=="
		if neg {
			op = "!="
		}
		val := uint32(0)
		if n != "no-mark" {
			id, ok := c.e.ID(m.pool, schema.NamedOwner(n))
			if !ok {
				return nil, "mark " + n + " has no number yet"
			}
			val = schema.Pools[m.pool].Encode(id)
		}
		b.add(fmt.Sprintf("%s & %s %s %s", m.expr, hex32(m.mask), op, hex32(val)))
	}
	if items := r.Get("connection-state").Items(); len(items) > 0 {
		var st []string
		for _, it := range items {
			st = append(st, it.Str())
		}
		b.add("ct state " + setText(st))
	}
	for _, it := range r.Get("connection-nat-state").Items() {
		b.add("ct status " + map[string]string{"srcnat": "snat", "dstnat": "dnat"}[it.Str()])
	}
	var evals []string
	if why := c.moreMatches(b, r, fam, fp, deny, &evals); why != "" {
		return nil, why
	}
	// A set statement goes ahead of the gates (nth, random), and a count set ahead of a rate set: a
	// packet a gate stopped never reached its set, so the line that counts a source "not in the set"
	// took it for one the full set had no room for. Every packet that matches the row's
	// other matches now reaches its sets, and an add to a count set can be said again on a later
	// line, which a rate update cannot.
	slices.SortStableFunc(evals, func(a, b string) int { return evalRank(a) - evalRank(b) })
	if s := r.Get("limit").Str(); s != "" {
		evals = append(evals, "limit rate "+rateText(s))
	}
	// What changes state each time it's looked at comes last, after a mark, so a line that only
	// logs or adds to an alias can leave it out, and not use up a limit or move a count.
	if len(evals) > 0 {
		b.add(evalMark + strings.Join(evals, " "))
	}
	return b.texts, ""
}

// evalRank orders a row's stateful matches: the count set, the rate set, then the gates.
func evalRank(e string) int {
	switch {
	case strings.HasPrefix(e, "add @cl_"):
		return 0
	case strings.HasPrefix(e, "update @dl_"):
		return 1
	}
	return 2
}

func newExpansion(fam int, t string) expansion {
	e := expansion{fam: fam, text: t}
	e.text, e.pre = e.split()
	return e
}

// evalMark is where a rule's matches with state of their own start.
const evalMark = "\x01"

// split gives an expansion's text both ways: with everything, and without what changes state.
func (e expansion) split() (all, pre string) {
	before, after, ok := strings.Cut(e.text, evalMark)
	if !ok {
		return e.text, e.text
	}
	return strings.TrimSpace(before + " " + after), strings.TrimSpace(before)
}

// relText writes a ttl or hop-limit value: a number, a range, or an operator and a number.
func relText(expr, v string) string {
	if op, n, ok := strings.Cut(v, ":"); ok {
		return expr + " " + map[string]string{"gt": ">", "lt": "<", "ne": "!="}[op] + " " + n
	}
	return expr + " " + v
}

func negText(expr, v string) string {
	if n, neg := splitNeg(v); neg {
		return expr + " != " + n
	}
	return expr + " " + v
}

// moreMatches is A-117's matches. A match of one family narrows the rule to that family.
func (c *compiler) moreMatches(b *builder, r schema.Row, fam int, fp string, deny bool, evals *[]string) string {
	get := func(n string) schema.Value { return r.Get(n) }
	if text, ok := addrMatch("ct original "+fp+" saddr", get("orig-src-address").Items(), fam, deny); !ok {
		return "orig-src-address has nothing of this family"
	} else {
		b.add(text)
	}
	if t := get("src-address-type").Str(); t != "" {
		b.add("fib saddr type " + t)
	}
	only := func(field string, want int) bool { return get(field).IsZero() || fam == want }
	for _, f4 := range []string{"ttl", "ipv4-options", "realm"} {
		if !only(f4, 4) {
			return f4 + " is IPv4's"
		}
	}
	for _, f6 := range []string{"hop-limit", "flow-label", "ip-header"} {
		if !only(f6, 6) {
			return f6 + " is IPv6's"
		}
	}
	if v := get("ttl").Str(); v != "" {
		b.add(relText("ip ttl", v))
	}
	if v := get("hop-limit").Str(); v != "" {
		b.add(relText("ip6 hoplimit", v))
	}
	if v := get("packet-size").Str(); v != "" {
		b.add(negText("meta length", v))
	}
	if v := get("nth").Str(); v != "" {
		n, rem, _ := strings.Cut(v, ":")
		*evals = append(*evals, "numgen inc mod "+n+" "+rem)
	}
	if v := get("random"); !v.IsZero() {
		*evals = append(*evals, fmt.Sprintf("numgen random mod 100 < %d", v.Int()))
	}
	if v := get("hash-split").Str(); v != "" {
		parts := strings.Split(v, ":")
		var keys []string
		for _, k := range strings.Split(parts[0], "+") {
			keys = append(keys, map[string]string{"src-address": fp + " saddr", "dst-address": fp + " daddr", "src-port": "th sport", "dst-port": "th dport", "protocol": "meta l4proto"}[k])
		}
		b.add(fmt.Sprintf("jhash %s mod %s seed 0x0 %s", strings.Join(keys, " . "), parts[1], parts[2]))
	}
	if v := get("symmetric-hash").Str(); v != "" {
		n, rem, _ := strings.Cut(v, ":")
		b.add("symhash mod " + n + " " + rem)
	}
	for _, it := range get("ip-header").Items() {
		n, isNeg := splitNeg(it.Str())
		word := map[string]string{"hop": "hbh", "dst": "dst", "route": "rt", "mh": "mh"}[n]
		b.add("exthdr " + word + map[bool]string{false: " exists", true: " missing"}[isNeg])
	}
	for _, it := range get("ipv4-options").Items() {
		n, isNeg := splitNeg(it.Str())
		b.add("ip option " + n + map[bool]string{false: " exists", true: " missing"}[isNeg])
	}
	if v := get("priority"); !v.IsZero() {
		b.add(fmt.Sprintf("meta priority %x:%x", v.Int()>>16, v.Int()&0xffff))
	}
	if v := get("connection-bytes").Str(); v != "" {
		b.add(negText("ct bytes", v))
	}
	if v := get("connection-direction").Str(); v != "" {
		b.add("ct direction " + v)
	}
	if items := get("connection-type").Items(); len(items) > 0 {
		b.add("ct helper " + helperNameSet(items))
	}
	if v := get("realm"); !v.IsZero() {
		b.add(fmt.Sprintf("meta rtclassid %d", v.Int()))
	}
	if v := get("flow-label"); !v.IsZero() {
		b.add(fmt.Sprintf("ip6 flowlabel %d", v.Int()))
	}
	if v := get("packet-type").Str(); v != "" {
		b.add("meta pkttype " + v)
	}
	if v := get("owner-user").Str(); v != "" {
		if name, ok := strings.CutPrefix(v, "addon:"); ok {
			// An addon by name, resolved to its uid, so a rule names the addon and not a number.
			// One that isn't installed has no uid, and the rule matches nothing (M9 audit).
			uid := -1
			for _, a := range c.in.Addons {
				if a.Name == name {
					uid = a.UID
				}
			}
			if uid < 0 {
				return "addon " + name + " isn't installed, so this rule can't match anything"
			}
			v = strconv.Itoa(uid)
		}
		b.add("meta skuid " + v)
	}
	if v := get("time").Str(); strings.TrimSpace(v) != "" {
		alts, why := c.timeAlts(v)
		if why != "" {
			return why
		}
		b.fork(alts)
	}
	if items := get("sctp-chunk").Items(); len(items) > 0 {
		var alts []string
		for _, it := range items {
			alts = append(alts, "sctp chunk "+it.Str()+" exists")
		}
		b.fork(alts)
	}
	// These two keep state per key in a set of the row's own, so they come last: a packet the
	// matches above don't take never touches its key.
	if v := get("dst-limit").Str(); v != "" {
		*evals = append(*evals, c.dstLimit(r.ID, v, fam, fp))
	}
	if v := get("connection-limit").Str(); v != "" {
		*evals = append(*evals, c.connLimit(r.ID, v, fam, fp))
	}
	return ""
}

var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// timeAlts writes a row's time, local to the box, as UTC, which is what the kernel compares: its day
// is the UTC day, and nft would only move the hour. Each local day's window becomes the pieces it is in
// UTC, split at UTC's midnight, so a window can't move a day's worth of hours onto the wrong day.
func (c *compiler) timeAlts(v string) (alts []string, why string) {
	c.out.TimeRows = true
	zone := c.in.Zone
	if zone == nil {
		zone = time.UTC
	}
	now := c.in.Now
	if now.IsZero() {
		now = time.Now()
	}
	_, off := now.In(zone).Zone()
	c.out.TZOffset = off
	bad := "the time " + strconv.Quote(v) + " isn't days, hours or both with a space between, so this rule can't match anything"
	// The schema takes only these forms. Anything else is refused here too, so a value that got past it
	// can never become a wider window than was written.
	daysPart, hoursPart := v, ""
	if i := strings.Index(v, " "); i >= 0 {
		daysPart, hoursPart = v[:i], v[i+1:]
	} else if strings.Contains(v, ":") {
		daysPart, hoursPart = "", v
	}
	dayNum := map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
	days := []int{0, 1, 2, 3, 4, 5, 6}
	if daysPart != "" {
		days = nil
		for _, d := range strings.Split(daysPart, ",") {
			n, ok := dayNum[d]
			if !ok {
				return nil, bad
			}
			days = append(days, n)
		}
	}
	start, end := 0, 86400
	if hoursPart != "" {
		a, b, ok := strings.Cut(hoursPart, "-")
		if !ok {
			return nil, bad
		}
		clock := func(s string) (int, bool) {
			if len(s) != 5 || s[2] != ':' {
				return 0, false
			}
			h, err1 := strconv.Atoi(s[:2])
			m, err2 := strconv.Atoi(s[3:])
			if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 || s[0] == '+' || s[0] == '-' || s[3] == '+' || s[3] == '-' {
				return 0, false
			}
			return h*3600 + m*60, true
		}
		var ok1, ok2 bool
		start, ok1 = clock(a)
		end, ok2 = clock(b)
		if !ok1 || !ok2 || start == end {
			return nil, bad
		}
		if end < start {
			end += 86400 // past midnight, into the next day
		}
	}
	// Each local day's window, as seconds into the UTC week, cut at each UTC midnight it crosses.
	const day, week = 86400, 7 * 86400
	hhmmss := func(s int) string { return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60) }
	var out []string
	for _, d := range days {
		cur := ((d*day+start-off)%week + week) % week
		for left := end - start; left > 0; {
			take := min(left, (cur/day+1)*day-cur)
			from := cur % day
			if from == 0 && take == day {
				out = append(out, fmt.Sprintf("meta day %q", weekdays[cur/day]))
			} else {
				out = append(out, fmt.Sprintf("meta day %q meta hour %q-%q", weekdays[cur/day], hhmmss(from), hhmmss(from+take-1)))
			}
			cur, left = (cur+take)%week, left-take
		}
	}
	return out, ""
}

func addrType(fam int) string { return map[int]string{4: "ipv4_addr", 6: "ipv6_addr"}[fam] }

// dstLimit is a per-key limit: rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]]. A source address
// in the key is grouped by the prefix, an IPv6 /64 unless the setting says otherwise.
func (c *compiler) dstLimit(id, v string, fam int, fp string) string {
	parts := strings.Split(v, ",")
	expire := "1m"
	if len(parts) > 2 {
		expire = parts[2]
	}
	a := addrType(fam)
	src := sourceKey(fam, ruleLimitBits(parts, 3, fam))
	k := map[string][2]string{
		"src-address":            {src, a},
		"dst-address":            {fp + " daddr", a},
		"src-and-dst-address":    {src + " . " + fp + " daddr", a + " . " + a},
		"dst-address-and-port":   {fp + " daddr . th dport", a + " . inet_service"},
		"addresses-and-dst-port": {src + " . " + fp + " daddr . th dport", a + " . " + a + " . inet_service"},
	}[parts[1]]
	key, typ := k[0], k[1]
	name := RuleDstLimitSet(id, v, fam)
	c.addSet(&Set{Name: name, Type: typ, Flags: "dynamic, timeout", Timeout: expire, Dyn: true})
	c.limitKeys[name] = key
	return fmt.Sprintf("update @%s { %s timeout %s limit rate %s }", name, key, expire, rateText(parts[0]))
}

// connLimit is count[,ipv4-prefix[,ipv6-prefix]]: more connections than count from one key.
func (c *compiler) connLimit(id, v string, fam int, fp string) string {
	parts := strings.Split(v, ",")
	name := RuleConnLimitSet(id, v, fam)
	key := sourceKey(fam, ruleLimitBits(parts, 1, fam))
	c.addSet(&Set{Name: name, Type: addrType(fam), Flags: "dynamic", Dyn: true})
	c.limitKeys[name] = key
	return fmt.Sprintf("add @%s { %s ct count over %s }", name, key, parts[0])
}

// otherFamilyProto says a protocol only exists on the other family.
func otherFamilyProto(p string, fam int) bool {
	return p == "1" && fam == 6 || (p == "58" || p == "ipv6-icmp") && fam == 4
}

// servicesMatch writes a dst-service or src-service list. Its services are alternatives: a packet
// matches if it's any of them. dir is dport or sport, for which side's port the services name.
func (c *compiler) servicesMatch(b *builder, items []schema.Value, dir string, fam int) string {
	if len(items) == 0 {
		return ""
	}
	var alts []string
	why := ""
	for _, it := range items {
		a, w := c.serviceAlts(it.Str(), dir, fam)
		if w != "" {
			why = w
		}
		for _, x := range a {
			if !slices.Contains(alts, x) {
				alts = append(alts, x)
			}
		}
	}
	if len(alts) == 0 {
		return why
	}
	b.fork(alts)
	return ""
}

func ifMatchText(field, name string, neg bool) string {
	if neg {
		return fmt.Sprintf("%s != %q", field, name)
	}
	return fmt.Sprintf("%s %q", field, name)
}

func (c *compiler) zoneMatch(field string, items []schema.Value) string {
	var pos, neg []string
	for _, it := range items {
		n, isNeg := splitNeg(it.Str())
		if isNeg {
			neg = append(neg, n)
		} else {
			pos = append(pos, n)
		}
	}
	out := ""
	if len(pos) == 1 {
		out = field + " @z_" + pos[0]
	} else if len(pos) > 1 {
		out = field + " { " + strings.Join(c.ifNames(pos), ", ") + " }"
	}
	if len(neg) == 1 {
		out = strings.TrimSpace(out + " " + field + " != @z_" + neg[0])
	} else if len(neg) > 1 {
		out = strings.TrimSpace(out + " " + field + " != { " + strings.Join(c.ifNames(neg), ", ") + " }")
	}
	return out
}

func (c *compiler) ifNames(zones []string) []string {
	var out []string
	for _, z := range zones {
		for _, n := range c.zoneIfs[z] {
			out = append(out, fmt.Sprintf("%q", n))
		}
	}
	if len(out) == 0 {
		// Matches nothing, which is what an empty zone should do. No real name is this.
		out = append(out, `"-none-"`)
	}
	return out
}

func (c *compiler) ports(b *builder, expr string, items []schema.Value) bool {
	var pos, neg []string
	for _, it := range items {
		n, isNeg := splitNeg(it.Str())
		if isNeg {
			neg = append(neg, n)
		} else {
			pos = append(pos, n)
		}
	}
	if len(pos) > 0 {
		b.add(expr + " " + setText(pos))
	}
	if len(neg) > 0 {
		b.add(expr + " != " + setText(neg))
	}
	return true
}

// serviceAlts is what a service holds, as alternatives: a set of protocol and port, what has no
// ports, and ICMP. Sets exist only for services something references, and one set serves both
// directions, as only the port it's matched against differs.
func (c *compiler) serviceAlts(name, dir string, fam int) ([]string, string) {
	flat, ok := fw.FlattenService(c.c, name)
	if !ok {
		return nil, "service " + name + " isn't known"
	}
	var alts []string
	set := c.serviceSet(name, flat)
	switch {
	case set == "":
	case flat.HasSrc():
		// The service's own source ports go beside its ports, the other way round on src-service.
		other := map[string]string{"dport": "sport", "sport": "dport"}[dir]
		alts = append(alts, "meta l4proto . th "+dir+" . th "+other+" @"+set)
	default:
		alts = append(alts, "meta l4proto . th "+dir+" @"+set)
	}
	var protos []string
	for _, p := range flat.Protos {
		if p == "icmp" && fam == 6 {
			p = "ipv6-icmp"
		}
		if !otherFamilyProto(p, fam) && !slices.Contains(protos, p) {
			protos = append(protos, p)
		}
	}
	if len(protos) > 0 {
		alts = append(alts, "meta l4proto "+setText(l4protos(protos)))
	}
	if len(flat.ICMP) > 0 {
		var names []string
		for _, n := range flat.ICMP {
			if slices.Contains(fw.ICMPFamilies(n), fam) {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			word := "icmp"
			if fam == 6 {
				word = "icmpv6"
			}
			alts = append(alts, word+" type "+setText(names))
		}
	}
	if len(alts) == 0 {
		return nil, "service " + name + " has nothing for this family"
	}
	return alts, ""
}

// serviceSet is a service's protocol and port pairs. What an owner set with set-ports replaces the
// ports of that owner's own row, by that row's name, and a row that's still waiting for its first
// ports matches nothing. So a dynamic row can't open a whole protocol.
func (c *compiler) serviceSet(name string, flat fw.Flat) string {
	ports := flat.Ports
	for _, d := range flat.DynRows {
		over, ok := []string(nil), false
		if c.in.ServicePorts != nil {
			over, ok = c.in.ServicePorts(d.Name)
		}
		if !ok {
			over = d.Ports
		}
		if len(over) > 0 {
			ports = append(ports, fw.Pairs(d.Protos, over, d.Src)...)
		}
	}
	if len(ports) == 0 && flat.Dynamic == "" {
		return ""
	}
	s := &Set{Name: "svc_" + name, Type: "inet_proto . inet_service", Flags: "interval"}
	// With source ports, it's a set of three, by its own name, as a set's type can't change in place
	// (A-172).
	if flat.HasSrc() {
		s = &Set{Name: "svcs_" + name, Type: "inet_proto . inet_service . inet_service", Flags: "interval"}
	}
	for _, p := range ports {
		if flat.HasSrc() {
			src := p.Src
			if src == "" {
				src = fw.AnyPort
			}
			s.Elements = append(s.Elements, p.Proto+" . "+p.Port+" . "+src)
			continue
		}
		s.Elements = append(s.Elements, p.Proto+" . "+p.Port)
	}
	c.addSet(s)
	if len(flat.DynRows) == 0 && flat.Dynamic == "" && !flat.HasSrc() {
		c.staticSvc[s.Name] = true
	}
	return s.Name
}

func icmpMatch(b *builder, items []schema.Value, fam int) string {
	if len(items) == 0 {
		return ""
	}
	word := "icmp"
	if fam == 6 {
		word = "icmpv6"
	}
	var names, neg []string
	var numeric []string
	negOther := false
	for _, it := range items {
		n, isNeg := splitNeg(it.Str())
		if icmpNameOnly(n) {
			if !slices.Contains(fw.ICMPFamilies(n), fam) {
				// A name of one family narrows the rule to it. Negated, every type here isn't it.
				negOther = negOther || isNeg
				continue
			}
			if isNeg {
				neg = append(neg, n)
			} else {
				names = append(names, n)
			}
			continue
		}
		t, code, hasCode := strings.Cut(n, ":")
		if isNeg {
			if hasCode {
				return "a type with a code can't be negated"
			}
			neg = append(neg, t)
			continue
		}
		s := word + " type " + t
		if hasCode {
			s += " " + word + " code " + code
		}
		numeric = append(numeric, s)
	}
	var alts []string
	if len(names) > 0 {
		alts = append(alts, word+" type "+setText(names))
	}
	alts = append(alts, numeric...)
	if len(alts) == 0 && len(neg) == 0 {
		if negOther {
			b.add("meta l4proto " + map[int]string{4: "icmp", 6: "ipv6-icmp"}[fam])
			return ""
		}
		return "no ICMP type here suits this family"
	}
	if len(alts) > 0 {
		b.fork(alts)
	}
	if len(neg) > 0 {
		b.add(word + " type != " + setText(neg))
	}
	return ""
}
