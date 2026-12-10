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

	"flintwall.org/flintwall/internal/kaddr"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/routing"
)

// The kernel's rule actions, from fib_rules.h.
const (
	frToTable     = 1
	frBlackhole   = 6
	frUnreachable = 7
	frProhibit    = 8
)

// Preference bands, A-40. Lower runs first. The kernel's own local rule stays at 0, so traffic for
// this box is always delivered first, and main and default are at 32766 and 32767. A band that's
// full refuses the commit, saying which, rather than letting a rule run after what it has to beat.
const (
	// The updater's download-via rules, which carry its uid and run ahead of everything that could take
	// its packets. The update code writes them, with the numbers from the routing schema.
	bandUpdaterLo = routing.UpdaterPrefLo
	bandUpdaterHi = routing.UpdaterPrefHi
	bandChecksLo  = bandUpdaterHi + 1 // a check's mark, and what stops a probe leaving another way: 3 each
	bandChecksHi  = 849
	// A strict L2TP underlay's rule for this box's own packets to its server (A-751): 1 each.
	bandUnderlayLo = 850
	bandUnderlayHi = 899
	// A diagnostic tool's temporary rules: one preference for each of the tools' four slots, ahead of
	// every announced prefix. Nothing else is placed here, so a rule left in it is a tool's own and
	// the tools' sweep removes it.
	ToolPrefLo = 900
	ToolPrefHi = 903
	// A prefix announced by BGP goes by BGP's best path both ways, not pinned (D-74): 1 each.
	bandAnnouncedLo = 904
	bandAnnouncedHi = 999
	bandReturnLo    = 1000 // a pinned reply goes back the way it came, whatever any rule says (D-74): 2 each
	bandReturnHi    = 1999
	bandSourceLo    = 2000 // a routed block leaves by its WAN (D-75): 2 each
	bandSourceHi    = 7999
	bandBeforeLo    = 8000 // before-vrf=yes
	bandBeforeHi    = 9999
	bandRulesLo     = 10000
	bandRulesHi     = 32000
	// What the box sends from an interface's own address leaves by it (A-785), behind every user
	// rule, so a rule of the user's, such as a kill switch's lookup-only one, still decides first
	// (A-792): 2 each.
	bandOwnLo     = 32001
	bandOwnHi     = 32765
	prefSpacing   = 16
	localPref     = 0
	mainPrefFirst = 32766
)

// RuleSpec is one kernel rule. A row of both families is two of these.
type RuleSpec struct {
	Owner        string // the row, or what generated it
	Generated    bool
	Because      string
	Family       int
	Pref         int
	Action       int
	Table        uint32
	Src, Dst     netip.Prefix
	IIF, OIF     string
	Mark, Mask   uint32
	HasMark      bool
	DPort, SPort string
	IPProto      int
	UID          string
	TOS          int
	Suppress     int // -1 is unset
	// What A-118 added. Goto is the preference a goto jumps to. Each Has says the one beside it
	// is set, as 0 is a value.
	Invert                   bool
	Goto                     int
	Realm                    uint32
	SupIfgroup               uint32
	HasSupIfgroup            bool
	DSCP, DSCPMask           int
	HasDSCP                  bool
	FlowLabel, FlowLabelMask uint32
}

func actionWord(a int) string {
	switch a {
	case frBlackhole:
		return "blackhole"
	case frUnreachable:
		return "unreachable"
	case frProhibit:
		return "prohibit"
	case frGoto:
		return "goto"
	}
	return "lookup"
}

// frGoto is FR_ACT_GOTO.
const frGoto = 2

// Key is the rule in full, as the kernel has no other name for one. Two with one key are one rule.
func (r *RuleSpec) Key() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d: ipv%d", r.Pref, r.Family)
	if r.Src.IsValid() {
		b.WriteString(" from " + r.Src.String())
	}
	if r.Dst.IsValid() {
		b.WriteString(" to " + r.Dst.String())
	}
	if r.IIF != "" {
		b.WriteString(" iif " + r.IIF)
	}
	if r.OIF != "" {
		b.WriteString(" oif " + r.OIF)
	}
	if r.HasMark {
		fmt.Fprintf(&b, " fwmark %#x/%#x", r.Mark, r.Mask)
	}
	if r.IPProto != 0 {
		fmt.Fprintf(&b, " ipproto %d", r.IPProto)
	}
	if r.SPort != "" {
		b.WriteString(" sport " + r.SPort)
	}
	if r.DPort != "" {
		b.WriteString(" dport " + r.DPort)
	}
	if r.UID != "" {
		b.WriteString(" uid " + r.UID)
	}
	if r.TOS != 0 {
		fmt.Fprintf(&b, " tos %#x", r.TOS)
	}
	if r.Suppress >= 0 {
		fmt.Fprintf(&b, " suppress %d", r.Suppress)
	}
	// Each of these only when set, so a key on record from before reads the same.
	if r.Invert {
		b.WriteString(" not")
	}
	if r.Realm != 0 {
		fmt.Fprintf(&b, " realms %#x", r.Realm)
	}
	if r.HasSupIfgroup {
		fmt.Fprintf(&b, " suppress_ifgroup %d", r.SupIfgroup)
	}
	if r.HasDSCP {
		fmt.Fprintf(&b, " dscp %d/%#x", r.DSCP, r.DSCPMask)
	}
	if r.FlowLabelMask != 0 {
		fmt.Fprintf(&b, " flowlabel %#x/%#x", r.FlowLabel, r.FlowLabelMask)
	}
	b.WriteString(" " + actionWord(r.Action))
	if r.Action == frToTable {
		fmt.Fprintf(&b, " table %d", r.Table)
	}
	if r.Action == frGoto {
		fmt.Fprintf(&b, " %d", r.Goto)
	}
	return b.String()
}

// ruleExtras reads the rule settings A-118 added. A goto's target is given its preference by the
// caller, once every row has one.
func ruleExtras(s *RuleSpec, r schema.EffRow) {
	s.Invert = r.Get("invert").Bool()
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
	if v := r.Get("suppress-ifgroup"); !v.IsZero() {
		s.SupIfgroup, s.HasSupIfgroup = uint32(v.Int()), true
	}
	if v := r.Get("dscp").Str(); v != "" {
		a, m, masked := strings.Cut(v, "/")
		n, _ := strconv.ParseUint(a, 0, 8)
		s.DSCP, s.DSCPMask, s.HasDSCP = int(n), 0x3f, true
		if masked {
			mm, _ := strconv.ParseUint(m, 0, 8)
			s.DSCPMask = int(mm)
		}
	}
	if v := r.Get("flow-label").Str(); v != "" {
		a, m, masked := strings.Cut(v, "/")
		n, _ := strconv.ParseUint(a, 0, 32)
		s.FlowLabel, s.FlowLabelMask = uint32(n), 0xfffff
		if masked {
			mm, _ := strconv.ParseUint(m, 0, 32)
			s.FlowLabelMask = uint32(mm)
		}
	}
}

// RulesDesired is what the config wants of the rule list.
type RulesDesired struct {
	Rules []RuleSpec
	// Prefs is every preference that's been given out, by owner: a rule keeps one while it's
	// disabled, and a rollback that brings one back gets the same number.
	Prefs map[string]int
}

// maxRetiredOwners is how many generated owners (an address, a prefix, a check) that no rule now
// uses keep their number on record. A WAN whose address or delegated prefix changes makes a new
// owner each time, and the record, written whole, would otherwise grow for the life of the box
// A row's number is kept for good, as a rollback brings the row back.
const maxRetiredOwners = 64

// pruneRetiredOwners takes the generated owners no rule uses off prefs, past maxRetiredOwners of
// them. A generated owner's name has a colon, a row's id has none. Which are kept is by name, so the
// same record gives the same answer on every pass.
func pruneRetiredOwners(prefs map[string]int, rules []RuleSpec) {
	live := make(map[string]bool, len(rules))
	for i := range rules {
		live[rules[i].Owner] = true
	}
	var retired []string
	for o := range prefs {
		if strings.Contains(o, ":") && !live[o] {
			retired = append(retired, o)
		}
	}
	if len(retired) <= maxRetiredOwners {
		return
	}
	sort.Strings(retired)
	for _, o := range retired[maxRetiredOwners:] {
		delete(prefs, o)
	}
}

// RuleInfo is one rule as the kernel has it.
type RuleInfo struct {
	RuleSpec
	Proto    uint8
	Detached bool
}

// RulesActual is what the kernel holds, and what's on record.
type RulesActual struct {
	Rules map[string]RuleInfo // by key, every rule of every writer
	Owned map[string]bool
	Prefs map[string]int
}

// Rules reconciles /routing/rule, and the rules that are generated.
type Rules struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Rules) Name() string { return "rules" }

// DependsOn implements recon.Subsystem. Rules go in after routes, so a rule never points at an
// empty table, and come out first, as the reverse pass runs the other way.
func (s *Rules) DependsOn() []string { return []string{"routes"} }

// prefRow is one row to place in a band.
type prefRow struct {
	ID string
}

// assignPrefs gives each rule of an ordered list a preference, strictly rising in list order.
// Whatever already rises keeps its number, chosen as the longest run that does, so moving one rule
// changes that rule alone. The rest take the middle of their gap. A gap that's run out means
// everything is respaced, and the plan adds each new rule before removing its old one.
func assignPrefs(ids []string, prev map[string]int, lo, hi int) map[string]int {
	out := map[string]int{}
	if len(ids) == 0 {
		return out
	}
	kept := longestRising(ids, prev, lo, hi)
	place := func() bool {
		i := 0
		last := lo
		for i < len(ids) {
			if kept[ids[i]] {
				out[ids[i]] = prev[ids[i]]
				last = prev[ids[i]]
				i++
				continue
			}
			j := i
			for j < len(ids) && !kept[ids[j]] {
				j++
			}
			count := j - i
			if j == len(ids) {
				// Off the end, spaced as usual.
				for n := 0; n < count; n++ {
					last += prefSpacing
					if last > hi {
						return false
					}
					out[ids[i+n]] = last
				}
			} else {
				next := prev[ids[j]]
				step := (next - last) / (count + 1)
				if step < 1 {
					return false
				}
				for n := 0; n < count; n++ {
					last += step
					out[ids[i+n]] = last
				}
			}
			i = j
		}
		return true
	}
	if !place() {
		// No gap left: respace the whole band.
		kept = map[string]bool{}
		out = map[string]int{}
		spacing := prefSpacing
		if room := (hi - lo) / (len(ids) + 1); room < spacing {
			spacing = max(room, 1) // a full band is one apart, and Desired refuses one fuller
		}
		for i, id := range ids {
			out[id] = lo + spacing*(i+1)
		}
	}
	return out
}

// longestRising picks which rules keep their numbers. Patience sorting is overkill for a list a
// person writes, so this is the plain quadratic form.
func longestRising(ids []string, prev map[string]int, lo, hi int) map[string]bool {
	n := len(ids)
	best := make([]int, n)
	from := make([]int, n)
	end := -1
	for i, id := range ids {
		from[i] = -1
		p, ok := prev[id]
		if !ok || p <= lo || p > hi {
			continue
		}
		best[i] = 1
		for j := 0; j < i; j++ {
			q, ok := prev[ids[j]]
			if ok && q > lo && q < p && best[j]+1 > best[i] {
				best[i], from[i] = best[j]+1, j
			}
		}
		if end < 0 || best[i] > best[end] {
			end = i
		}
	}
	out := map[string]bool{}
	for end >= 0 {
		out[ids[end]] = true
		end = from[end]
	}
	return out
}

// assignFixed gives generated rules a stable block each. They have no order among themselves, so
// a number given out is kept, for its owner to find again, and a new one takes the first gap. Only
// with no gap left does one go to a number whose owner has gone. Running out then is refused, rather
// than letting a rule run after the ones it has to beat.
func assignFixed(what string, owners []string, size int, prev map[string]int, lo, hi int) (map[string]int, error) {
	used := map[int]bool{}
	out := map[string]int{}
	for _, o := range owners {
		if p, ok := prev[o]; ok && p >= lo && p+size-1 <= hi {
			out[o] = p
			for i := 0; i < size; i++ {
				used[p+i] = true
			}
		}
	}
	// A number given out earlier stays taken, so what comes back gets its own again.
	for o, p := range prev {
		if p >= lo && p <= hi && !slices.Contains(owners, o) {
			for i := 0; i < size; i++ {
				used[p+i] = true
			}
		}
	}
	sorted := slices.Clone(owners)
	sort.Strings(sorted)
	for _, o := range sorted {
		if _, ok := out[o]; ok {
			continue
		}
		find := func(taken map[int]bool) (int, bool) {
		search:
			for p := lo; p+size-1 <= hi; p += size {
				for i := 0; i < size; i++ {
					if taken[p+i] {
						continue search
					}
				}
				return p, true
			}
			return 0, false
		}
		p, ok := find(used)
		if !ok {
			live := map[int]bool{}
			for _, q := range out {
				for i := 0; i < size; i++ {
					live[q+i] = true
				}
			}
			if p, ok = find(live); !ok {
				return nil, fmt.Errorf("%s: preferences %d to %d hold %d, and this needs %d. Past that a rule would run after what it has to come before", what, lo, hi, (hi-lo+1)/size, len(owners))
			}
		}
		out[o] = p
		for i := 0; i < size; i++ {
			used[p+i] = true
		}
	}
	return out, nil
}

// canonRange gives a port or range the one spelling the kernel's answer is read back in, as a rule's
// key is all it has for a name. 80-80 is 80, and 0080 is 80.
func canonRange(s string) string {
	if s == "" {
		return ""
	}
	a, b, ranged := strings.Cut(s, "-")
	lo, _ := strconv.Atoi(a)
	hi := lo
	if ranged {
		hi, _ = strconv.Atoi(b)
	}
	if lo == hi {
		return strconv.Itoa(lo)
	}
	return strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
}

func canonUIDs(s string) string {
	if s == "" {
		return ""
	}
	a, b, _ := strings.Cut(s, "-")
	lo, _ := strconv.ParseUint(a, 10, 32)
	hi, _ := strconv.ParseUint(b, 10, 32)
	return strconv.FormatUint(lo, 10) + "-" + strconv.FormatUint(hi, 10)
}

// lookupOnlyBlackhole is the rule after a lookup-only rule's lookup, with its selectors, that ends
// what the table didn't take (A-779). The table's terminal ends it for anything else, but an IPv6
// lookup for a socket bound to an interface (SO_BINDTODEVICE) passes over a route by another
// interface, the terminal included, as the kernel puts a blackhole on lo, and so went on to main.
func lookupOnlyBlackhole(r RuleSpec) RuleSpec {
	r.Owner += " bound"
	r.Generated = true
	r.Because = "what a lookup-only rule's table didn't take, for a socket bound to an interface"
	r.Pref++
	r.Action, r.Table = frBlackhole, 0
	return r
}

// roomAfter says whether every lookup-only rule's next preference is free for its blackhole.
func roomAfter(ids []string, prefs map[string]int, lookupOnly map[string]bool) bool {
	taken := map[int]bool{}
	for _, id := range ids {
		taken[prefs[id]] = true
	}
	for _, id := range ids {
		if lookupOnly[id] && taken[prefs[id]+1] {
			return false
		}
	}
	return true
}

func actionOf(word string) int {
	switch word {
	case "blackhole":
		return frBlackhole
	case "unreachable":
		return frUnreachable
	case "prohibit":
		return frProhibit
	}
	return frToTable
}

var protoNumbers = map[string]int{"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58, "gre": 47, "esp": 50, "sctp": 132}

// Desired implements recon.Subsystem. It's pure: it reads the config, and the preferences on
// record, which only Apply writes.
func (s *Rules) Desired(e *schema.Effective) (recon.State, error) {
	var prev map[string]int
	s.k.read(func(st *record) { prev = maps.Clone(st.RulePrefs) })
	if prev == nil {
		prev = map[string]int{}
	}
	ids, _, err := tableIDs(e)
	if err != nil {
		return nil, err
	}
	d := &RulesDesired{Prefs: maps.Clone(prev)}
	rows := e.Rows(routing.Rule.Path)
	var front, back []string
	for _, r := range rows {
		if r.Get("before-vrf").Bool() || r.Get("vrf").Str() != "" && r.Get("vrf").Str() != "main" {
			front = append(front, r.ID)
		} else {
			back = append(back, r.ID)
		}
	}
	// Each rule needs a number of its own above the band's floor, as order is all a preference says.
	for _, b := range []struct {
		what   string
		ids    []string
		lo, hi int
	}{{"rules with before-vrf=yes", front, bandBeforeLo, bandBeforeHi}, {"routing rules", back, bandRulesLo, bandRulesHi}} {
		if len(b.ids) > b.hi-b.lo {
			return nil, fmt.Errorf("%s: preferences %d to %d hold %d, and there are %d", b.what, b.lo+1, b.hi, b.hi-b.lo, len(b.ids))
		}
	}
	lookupOnly := map[string]bool{}
	for _, r := range rows {
		if r.Get("action").IsWord("lookup-only-in-table") {
			lookupOnly[r.ID] = true
		}
	}
	for _, b := range []struct {
		ids    []string
		lo, hi int
	}{{front, bandBeforeLo, bandBeforeHi}, {back, bandRulesLo, bandRulesHi}} {
		got := assignPrefs(b.ids, prev, b.lo, b.hi)
		// A lookup-only rule's blackhole takes the preference after its own (A-779). A band whose
		// numbers have closed up round one is spaced again, and the plan adds before it removes.
		if !roomAfter(b.ids, got, lookupOnly) {
			got = assignPrefs(b.ids, map[string]int{}, b.lo, b.hi)
			if !roomAfter(b.ids, got, lookupOnly) {
				return nil, fmt.Errorf("routing rules: preferences %d to %d leave no room for a lookup-only rule's blackhole after it", b.lo+1, b.hi)
			}
		}
		maps.Copy(d.Prefs, got)
	}
	// A virtual MAC's macvlans stand for their parent (A-3175).
	vmacs := schemaha.VMACs(e)
	// The keys so far, so a rule is compared with the set and not with every rule before it (N-1).
	seen := make(map[string]bool, len(d.Rules))
	for i := range d.Rules {
		seen[d.Rules[i].Key()] = true
	}
	for _, r := range rows {
		if !r.Enabled() {
			continue
		}
		base := RuleSpec{Owner: r.ID, Pref: d.Prefs[r.ID], Action: actionOf(r.Get("action").Str()), Suppress: -1,
			IIF: r.Get("interface").Str(), OIF: r.Get("oif").Str(), DPort: canonRange(r.Get("dst-port").Str()), SPort: canonRange(r.Get("src-port").Str()), UID: canonUIDs(r.Get("uid-range").Str())}
		if t := r.Get("tos"); !t.IsZero() {
			base.TOS = int(t.Int())
		}
		ruleExtras(&base, r)
		if g := r.Get("goto").Str(); g != "" {
			p, ok := d.Prefs[g]
			if !ok {
				continue // its target has no preference yet, which the check refuses
			}
			base.Action, base.Goto = frGoto, p
		}
		if v := r.Get("suppress-prefixlength"); !v.IsZero() {
			base.Suppress = int(v.Int())
		}
		if v := r.Get("ip-protocol"); !v.IsZero() {
			if n, ok := protoNumbers[v.Str()]; ok {
				base.IPProto = n
			} else {
				base.IPProto = int(v.Int())
			}
		}
		if base.Action == frToTable {
			t, ok := ids[r.Get("table").Str()]
			if !ok {
				continue // a view with no numbers
			}
			base.Table = t
		}
		if name := r.Get("routing-mark").Str(); name != "" {
			n, ok := e.ID(schema.PoolRoutingMark, schema.NamedOwner(name))
			if !ok {
				continue
			}
			base.Mark, base.Mask, base.HasMark = schema.Pools[schema.PoolRoutingMark].Encode(n), routing.RoutingMarkField, true
		} else if v := r.Get("fwmark"); !v.IsZero() {
			base.Mark, base.Mask, base.HasMark = uint32(v.Int()), uint32(r.Get("fwmask").Int()), true
		}
		srcS, dstS := r.Get("src-address").Str(), r.Get("dst-address").Str()
		if p, err := netip.ParsePrefix(srcS); err == nil {
			base.Src = p
		}
		if p, err := netip.ParsePrefix(dstS); err == nil {
			base.Dst = p
		}
		add := func(x RuleSpec) {
			k := x.Key()
			if seen[k] {
				return
			}
			seen[k] = true
			d.Rules = append(d.Rules, x)
			if lookupOnly[r.ID] {
				bh := lookupOnlyBlackhole(x)
				seen[bh.Key()] = true
				d.Rules = append(d.Rules, bh)
			}
		}
		for _, fam := range routing.RuleFamilies(r.Get("family").Str(), srcS, dstS) {
			one := base
			one.Family = fam
			if r.Get("dst-service").IsZero() && r.Get("src-service").IsZero() {
				for _, v := range vmacRuleCopies(one, vmacs) {
					add(v)
				}
				continue
			}
			// A kernel rule takes one protocol and one port range, so a service is one each (A-115).
			for _, v := range serviceRuleParts(e.Config, r.Get, fam, s.k.ServicePorts) {
				x := one
				x.IPProto, x.DPort, x.SPort = v.proto, v.dport, v.sport
				for _, y := range vmacRuleCopies(x, vmacs) {
					add(y)
				}
			}
		}
	}
	if err := s.addCheckRules(d, e, ids, prev); err != nil {
		return nil, err
	}
	if err := s.addReturnRules(d, e, prev); err != nil {
		return nil, err
	}
	if err := s.addUnderlayRules(d, e, prev); err != nil {
		return nil, err
	}
	if err := addAnnouncedRules(d, e, prev); err != nil {
		return nil, err
	}
	pruneRetiredOwners(d.Prefs, d.Rules)
	return d, nil
}

// vmacRuleCopies is a rule and, when its iif or oif is the parent of virtual-MAC macvlans, the
// same rule once for each macvlan, at the same preference (A-3175). The kernel matches one exact name a
// rule, and the hosts' traffic to the virtual MAC arrives on the macvlan. An inverted rule is the one
// rule: two inverted rules would match each other's traffic, so W-HA-44 says what it does instead.
func vmacRuleCopies(r RuleSpec, vmacs map[string][]string) []RuleSpec {
	out := []RuleSpec{r}
	if r.Invert || len(vmacs) == 0 {
		return out
	}
	for _, m := range vmacs[r.IIF] {
		x := r
		x.IIF = m
		out = append(out, x)
	}
	if r.OIF != "" {
		for _, x := range slices.Clone(out) {
			for _, m := range vmacs[r.OIF] {
				y := x
				y.OIF = m
				out = append(out, y)
			}
		}
	}
	return out
}

// Announced is every prefix an enabled BGP peer announces with network, with the table its
// peer's routes go to: the prefixes D-74 takes out of the return path.
func Announced(e *schema.Effective) map[netip.Prefix]string {
	out := map[netip.Prefix]string{}
	for _, p := range e.Rows(routing.BGPPeerPath) {
		if !p.Enabled() {
			continue
		}
		row, _ := e.Config.Row(routing.BGPPeerPath, p.ID)
		nets, _ := routing.PeerValue(e.Registry, e.Config, row, "network")
		table, _ := routing.PeerValue(e.Registry, e.Config, row, "routing-table")
		ref := table.Str()
		if ref == "" {
			if in, ok := routing.PeerInstance(e.Config, row); ok {
				ref = in.Get("routing-table").Str()
			}
		}
		if ref == "" {
			ref = "main"
		}
		for _, n := range nets.Items() {
			if pp, err := netip.ParsePrefix(n.Str()); err == nil {
				out[pp.Masked()] = ref
			}
		}
	}
	return out
}

func announcedOverlaps(e *schema.Effective, p netip.Prefix) bool {
	for a := range Announced(e) {
		if a.Overlaps(p) {
			return true
		}
	}
	return false
}

// addAnnouncedRules sends traffic from an announced prefix by its BGP table, ahead of the return
// path's marks, so a connection to or from the block isn't pinned to the WAN it came by: BGP's best
// path decides both ways, and failover keeps it (D-74, A-362).
func addAnnouncedRules(d *RulesDesired, e *schema.Effective, prev map[string]int) error {
	ann := Announced(e)
	if len(ann) == 0 {
		return nil
	}
	ids, _, err := tableIDs(e)
	if err != nil {
		return err
	}
	var owners []string
	byOwner := map[string]netip.Prefix{}
	for p := range ann {
		o := "announced:" + p.String()
		owners = append(owners, o)
		byOwner[o] = p
	}
	sort.Strings(owners)
	got, err := assignFixed("prefixes announced by BGP", owners, 1, prev, bandAnnouncedLo, bandAnnouncedHi)
	if err != nil {
		return err
	}
	maps.Copy(d.Prefs, got)
	for _, o := range owners {
		p := byOwner[o]
		table, ok := ids[ann[p]]
		if !ok {
			table = tableMain
		}
		d.Rules = append(d.Rules, RuleSpec{Owner: o, Generated: true, Because: p.String() + " is announced by BGP: not pinned",
			Family: familyInt(p.Addr()), Pref: got[o], Action: frToTable, Table: table, Src: p, Suppress: -1})
	}
	return nil
}

type rulePart struct {
	proto        int
	dport, sport string
}

// servicePart is one protocol of a service, with its port or range, or "" for a protocol with none,
// and the service's own source port or range, or "" for any (A-172).
type servicePart struct {
	proto     int
	port, src string
}

// serviceParts is what a service holds on a family, as the kernel's rules can say it. A row with an
// owner takes the ports set-ports left, and one still waiting for its first ports holds nothing, so
// it can't steer a whole protocol. ICMP types are refused by lint, as a rule can't match one.
func serviceParts(c *schema.Config, name string, fam int, ports func(string) ([]string, bool)) []servicePart {
	flat, ok := fwschema.FlattenService(c, name)
	if !ok {
		return nil
	}
	num := func(p string) (int, bool) {
		if p == "icmp" && fam == 6 {
			p = "ipv6-icmp"
		}
		n, ok := protoNumbers[p]
		if !ok {
			var err error
			if n, err = strconv.Atoi(p); err != nil {
				return 0, false
			}
		}
		if n == 1 && fam == 6 || n == 58 && fam == 4 {
			return 0, false
		}
		return n, true
	}
	var out []servicePart
	add := func(p, port, src string) {
		if n, ok := num(p); ok {
			if port == fwschema.AnyPort {
				port = ""
			}
			if src != "" {
				src = canonRange(src)
			}
			sp := servicePart{n, canonRange(port), src}
			if !slices.Contains(out, sp) {
				out = append(out, sp)
			}
		}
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
	for _, p := range flat.Protos {
		add(p, "", "")
	}
	return out
}

// bothPorts is the one port or range two parts both allow, "" being any, or false if they allow none.
func bothPorts(a, b string) (string, bool) {
	switch {
	case a == "":
		return b, true
	case b == "":
		return a, true
	}
	alo, ahi, ok1 := fwschema.PortRange(a)
	blo, bhi, ok2 := fwschema.PortRange(b)
	if !ok1 || !ok2 {
		return "", false
	}
	lo, hi := max(alo, blo), min(ahi, bhi)
	if lo > hi {
		return "", false
	}
	return canonRange(fmt.Sprintf("%d-%d", lo, hi)), true
}

// serviceRuleParts is a row's dst-service and src-service as kernel rules. With both, each pairing
// of one protocol is a rule, so a packet has to be both, as on a firewall row.
func serviceRuleParts(c *schema.Config, get func(string) schema.Value, fam int, ports func(string) ([]string, bool)) []rulePart {
	side := func(field string) ([]servicePart, bool) {
		items := get(field).Items()
		if len(items) == 0 {
			return nil, false
		}
		var all []servicePart
		for _, it := range items {
			all = append(all, serviceParts(c, it.Str(), fam, ports)...)
		}
		return all, true
	}
	dst, hasDst := side("dst-service")
	src, hasSrc := side("src-service")
	var out []rulePart
	switch {
	case hasDst && hasSrc:
		// A destination service's own source ports and a source service's ports both say what the
		// source port is, so it's what they share, and the same the other way.
		for _, a := range dst {
			for _, b := range src {
				if a.proto != b.proto {
					continue
				}
				dport, ok1 := bothPorts(a.port, b.src)
				sport, ok2 := bothPorts(b.port, a.src)
				if ok1 && ok2 {
					out = append(out, rulePart{a.proto, dport, sport})
				}
			}
		}
	case hasDst:
		for _, a := range dst {
			out = append(out, rulePart{proto: a.proto, dport: a.port, sport: a.src})
		}
	default:
		for _, b := range src {
			out = append(out, rulePart{proto: b.proto, sport: b.port, dport: b.src})
		}
	}
	return out
}

func familyInt(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

// addCheckRules keeps each probe to its own path. A marked probe looks in its table, and a second
// rule stops it there if that has no answer, rather than finding the route the check controls and
// calling a dead path healthy. A third, on both families, lets the reply through reverse-path filtering when
// nothing else routes back to the target, which is exactly when the route it controls is out.
func (s *Rules) addCheckRules(d *RulesDesired, e *schema.Effective, ids map[string]uint32, prev map[string]int) error {
	var owners []string
	type item struct {
		owner   string
		table   uint32
		mark    uint32
		targets []netip.Addr
		name    string
		from    []netip.Addr
	}
	var items []item
	for _, c := range e.Rows(routing.Check.Path) {
		if !c.Enabled() {
			continue
		}
		targets := routing.CheckTargetAddrs(c.Get("target"))
		if len(targets) == 0 {
			continue
		}
		// gateway=dhcp with no lease yet still has its private table, which leads nowhere (A-1749).
		hasGw := !c.Get("gateway").IsZero()
		ref := c.Get("routing-table").Str()
		if !hasGw && ref == "main" {
			continue
		}
		var table uint32
		if hasGw {
			n, ok := e.ID(schema.PoolTable, c.ID)
			if !ok {
				continue
			}
			table = n
		} else if n, ok := ids[ref]; ok {
			table = n
		} else {
			continue
		}
		m, ok := e.ID(schema.PoolRoutingMark, c.ID)
		if !ok {
			continue
		}
		owner := "check:" + c.ID
		owners = append(owners, owner)
		items = append(items, item{owner: owner, table: table, mark: schema.Pools[schema.PoolRoutingMark].Encode(m), targets: targets, name: c.Get("name").Str(), from: checkSources(e, c, targets[0])})
	}
	got, err := assignFixed("health checks with a private path", owners, 3, prev, bandChecksLo, bandChecksHi)
	if err != nil {
		return err
	}
	maps.Copy(d.Prefs, got)
	for _, it := range items {
		why := "check " + it.name + "'s private path"
		fam := familyInt(it.targets[0])
		p := got[it.owner]
		d.Rules = append(d.Rules, RuleSpec{Owner: it.owner, Generated: true, Because: why, Family: fam, Pref: p, Action: frToTable, Table: it.table, Mark: it.mark, Mask: routing.RoutingMarkField, HasMark: true, Suppress: -1})
		d.Rules = append(d.Rules, RuleSpec{Owner: it.owner, Generated: true, Because: why, Family: fam, Pref: p + 1, Action: frBlackhole, Mark: it.mark, Mask: routing.RoutingMarkField, HasMark: true, Suppress: -1})
		// The reply's way back, for the reverse-path lookup, which is made with iif lo and the reply's
		// destination, the probe's source, as its source: on both families, as a zone's rpf filters
		// IPv6 too, one for each source and target. Scoped to that source, so the box's other
		// traffic to the target takes main and fails over with it, and two checks of the same
		// target each have their own. With no source known at all there is none: the rule it was, by
		// the target alone, took every packet this box sent to the target into a check's path (A-5174).
		for _, target := range it.targets {
			dst := netip.PrefixFrom(target, target.BitLen())
			for _, a := range it.from {
				d.Rules = append(d.Rules, RuleSpec{Owner: it.owner, Generated: true, Because: why, Family: fam, Pref: p + 2, Action: frToTable, Table: it.table,
					Src: netip.PrefixFrom(a, a.BitLen()), Dst: dst, IIF: "lo", Suppress: -1})
			}
		}
	}
	return nil
}

// checkKernelAddrs and checkKernelAddrsAll read the kernel's addresses, an interface's and every
// interface's, as the firewall's dynamic aliases read them (A-3733). Tests replace them.
var (
	checkKernelAddrs    = kaddr.Read
	checkKernelAddrsAll = kaddr.ReadAll
)

// checkSources is the addresses a check's probes can come from, of the target's family: its
// source-address; else the global addresses the config and the dynamic layer give its
// source-interface, or the subnet of its gateway, or, for a check that names only a routing table, the
// interfaces and gateways that table's routes go by; else the kernel's own there, such as an address made
// from a router advertisement (A-5174). None when none is known anywhere.
func checkSources(e *schema.Effective, c schema.EffRow, target netip.Addr) []netip.Addr {
	out := configSources(e, c, target)
	if len(out) > 0 {
		return out
	}
	devs, gws := checkScope(e, c, target)
	take := func(list []liveaddr.KernelAddr, onGw bool) {
		for _, x := range list {
			if !x.Global || x.Addr.Is4() != target.Is4() || x.Addr.IsLinkLocalUnicast() || x.Addr.Is4In6() {
				continue
			}
			if onGw && !slices.ContainsFunc(gws, func(g netip.Addr) bool { return netip.PrefixFrom(x.Addr, x.Bits).Masked().Contains(g) }) {
				continue
			}
			if !slices.Contains(out, x.Addr) {
				out = append(out, x.Addr)
			}
		}
	}
	for _, dev := range devs {
		take(checkKernelAddrs(dev), false)
	}
	if len(gws) > 0 {
		all, _ := checkKernelAddrsAll()
		for _, list := range all {
			take(list, true)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// checkScope is where a check's probes leave, for the sources they can come from: its
// source-interface; else its gateway's address; else, for a check that names only a routing table, the
// interfaces and gateway addresses of that table's routes of the target's family, as the kernel picks
// the probe's source from the route it takes there. Its gateway (a word such as dhcp, with no address
// yet) or no table leaves none, and so no reply rule.
func checkScope(e *schema.Effective, c schema.EffRow, target netip.Addr) (devs []string, gws []netip.Addr) {
	if dev := c.Get("source-interface").Str(); dev != "" {
		return []string{dev}, nil
	}
	if !c.Get("gateway").IsZero() {
		if gw, ok := parseMaybeAddr(c.Get("gateway").Str()); ok {
			return nil, []netip.Addr{gw}
		}
		return nil, nil
	}
	ref := c.Get("routing-table").Str()
	if ref == "" || ref == "main" {
		return nil, nil
	}
	for _, r := range ipfam.EffRoutes(e) {
		if !r.Enabled() || r.Get("routing-table").Str() != ref {
			continue
		}
		if dst, err := netip.ParsePrefix(r.Get("dst-address").Str()); err != nil || dst.Addr().Is4() != target.Is4() {
			continue
		}
		for _, it := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(it.Str())
			switch {
			case a.IsValid() && !slices.Contains(gws, a):
				gws = append(gws, a)
			case !a.IsValid() && dev != "" && !it.IsWord("dhcp") && !slices.Contains(devs, dev):
				devs = append(devs, dev)
			}
		}
	}
	return devs, gws
}

// configSources is checkSources from the config and the dynamic layer alone.
func configSources(e *schema.Effective, c schema.EffRow, target netip.Addr) []netip.Addr {
	if v := c.Get("source-address"); !v.IsWord("auto") && !v.IsZero() {
		if a, err := netip.ParseAddr(v.Str()); err == nil {
			return []netip.Addr{a}
		}
	}
	devs, gws := checkScope(e, c, target)
	var out []netip.Addr
	for _, r := range ipfam.EffAddresses(e) {
		if !r.Enabled() || WaitsForPool(r) {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || p.Addr().Is4() != target.Is4() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		onGw := slices.ContainsFunc(gws, func(g netip.Addr) bool { return p.Masked().Contains(g) })
		if !onGw && !slices.Contains(devs, r.Get("interface").Str()) {
			continue
		}
		if !slices.Contains(out, p.Addr()) {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func parseMaybeAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil
}

// addReturnRules puts the return path's rules ahead of every user rule (D-74, D-75), and the box's own
// addresses' behind them (A-785, A-792).
func (s *Rules) addReturnRules(d *RulesDesired, e *schema.Effective, prev map[string]int) error {
	specs := s.k.ReturnSpecs(e)
	vmacs := schemaha.VMACs(e)
	// A routed prefix leaves by its interface only while that interface's default of its family is
	// in: one a check has withdrawn lets it go by main, to the next WAN's translation, which is what
	// a provider's prefix used inside with no translation needs to fail over (A-1751). What would leave
	// that way untranslated, the WAN guard drops and counts.
	out := s.k.checkWithdrawn(e)
	for i := range specs {
		specs[i].Sources = slices.DeleteFunc(slices.Clone(specs[i].Sources), func(p netip.Prefix) bool {
			return out[specs[i].Iface][familyInt(p.Addr())]
		})
	}
	var marks, sources, own []string
	for _, r := range specs {
		marks = append(marks, "return:"+r.Iface)
		for _, p := range r.Sources {
			sources = append(sources, "source:"+r.Iface+":"+p.String())
		}
		for _, p := range r.Own {
			own = append(own, "own:"+r.Iface+":"+p.String())
		}
	}
	got, err := assignFixed("interfaces whose replies go back the way they came", marks, 2, prev, bandReturnLo, bandReturnHi)
	if err != nil {
		return err
	}
	src, err := assignFixed("routed prefixes leaving by their WAN", sources, 2, prev, bandSourceLo, bandSourceHi)
	if err != nil {
		return err
	}
	ownPrefs, err := assignFixed("the box's own addresses leaving by their interface", own, 2, prev, bandOwnLo, bandOwnHi)
	if err != nil {
		return err
	}
	maps.Copy(src, ownPrefs)
	maps.Copy(d.Prefs, got)
	maps.Copy(d.Prefs, src)
	for _, r := range specs {
		owner := "return:" + r.Iface
		for _, fam := range r.Families() {
			table := r.Table4
			if fam == 6 {
				table = r.Table6
			}
			d.Rules = append(d.Rules, RuleSpec{Owner: owner, Generated: true, Because: r.Why, Family: fam, Pref: got[owner], Action: frToTable, Table: table,
				Mark: r.Mark, Mask: routing.RoutingMarkField, HasMark: true, Suppress: -1})
			// Flow offload works out the way back with this interface as the output, and no mark, when
			// the first packet it sees came in by this WAN. main would answer with another WAN's
			// default, which IPv6 refuses and IPv4 takes as on-link, so the way back needs its own rule.
			for _, x := range vmacRuleCopies(RuleSpec{Owner: owner, Generated: true, Because: r.Why, Family: fam, Pref: got[owner] + 1, Action: frToTable, Table: table,
				OIF: r.Iface, Suppress: -1}, vmacs) {
				d.Rules = append(d.Rules, x)
			}
		}
		type srcRule struct {
			key, why string
			p        netip.Prefix
		}
		var srcs []srcRule
		for _, p := range r.Sources {
			srcs = append(srcs, srcRule{"source:" + r.Iface + ":" + p.String(), p.String() + " leaves by " + r.Iface, p})
		}
		for _, p := range r.Own {
			srcs = append(srcs, srcRule{"own:" + r.Iface + ":" + p.String(), "what the box sends from " + p.Addr().String() + ", " + r.Iface + "'s own address, leaves by it", p})
		}
		for _, sp := range srcs {
			key, p := sp.key, sp.p
			fam := familyInt(p.Addr())
			table := r.Table4
			if fam == 6 {
				table = r.Table6
			}
			// Local networks stay local: main, without its default.
			d.Rules = append(d.Rules, RuleSpec{Owner: key, Generated: true, Because: sp.why, Family: fam, Pref: src[key], Action: frToTable, Table: tableMain, Src: p, Suppress: 0})
			d.Rules = append(d.Rules, RuleSpec{Owner: key, Generated: true, Because: sp.why, Family: fam, Pref: src[key] + 1, Action: frToTable, Table: table, Src: p, Suppress: -1})
		}
	}
	return nil
}

type ruleAction struct {
	Do    string // create, adopt, remove, forget, prefs, ensure
	Spec  RuleSpec
	Key   string
	Prefs map[string]int
	D     *RulesDesired
}

// Plan implements recon.Subsystem. It's pure. A moved rule is a new one and an old one, added
// first and removed after, so there's never a moment with neither.
func (s *Rules) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*RulesDesired)
	if actual == nil {
		return []recon.Op{{Kind: "ensure", Object: "rules", Impact: schema.Live, Data: ruleAction{Do: "ensure", D: d}}}
	}
	a := actual.(*RulesActual)
	var out []recon.Op
	wanted := map[string]bool{}
	for i := range d.Rules {
		r := &d.Rules[i]
		key := r.Key()
		wanted[key] = true
		got, there := a.Rules[key]
		switch {
		case !there:
			out = append(out, recon.Op{Kind: "create", Object: key, Impact: schema.Live, Because: r.Because, Data: ruleAction{Do: "create", Spec: *r, Key: key}})
		case got.Proto == protoRule && !a.Owned[key]:
			out = append(out, recon.Op{Kind: "adopt", Object: key, Impact: schema.Live, Data: ruleAction{Do: "adopt", Key: key}})
		}
	}
	if !maps.Equal(d.Prefs, a.Prefs) {
		out = append(out, recon.Op{Kind: "update", Object: "rule preferences", Impact: schema.Live, Data: ruleAction{Do: "prefs", Prefs: d.Prefs}})
	}
	keys := make([]string, 0, len(a.Owned))
	for k := range a.Owned {
		if !wanted[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got, there := a.Rules[k]; there {
			out = append(out, recon.Op{Kind: "remove", Object: k, Remove: true, Impact: schema.Live, Data: ruleAction{Do: "remove", Spec: got.RuleSpec, Key: k}})
		} else {
			out = append(out, recon.Op{Kind: "forget", Object: k, Remove: true, Impact: schema.Live, Data: ruleAction{Do: "forget", Key: k}})
		}
	}
	return out
}

// Check implements recon.Subsystem.
func (s *Rules) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem. Every rule is a must-hold: the kernel keeps them whatever
// happens to an interface, so one that's gone is something going wrong.
func (s *Rules) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "rules", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	d := desired.(*RulesDesired)
	s.k.lastRules.Store(d)
	a := got.(*RulesActual)
	var out []recon.Drift
	for i := range d.Rules {
		key := d.Rules[i].Key()
		if _, there := a.Rules[key]; !there {
			out = append(out, recon.Drift{Object: "rule " + key, Field: "present", Want: "installed", Got: "removed-externally", MustHold: true})
		}
	}
	return out
}

// Foreign implements recon.ForeignReporter. The kernel's own rules are its own business.
func (s *Rules) Foreign(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "rules", Field: "read", Want: "readable", Got: err.Error()}}
	}
	return foreignRules(got.(*RulesActual))
}

// foreignRules are the kernel's rules no config row or generator owns, bar the kernel's own and the
// updater's: its download-via rules carry its uid in the preferences set aside for it.
func foreignRules(a *RulesActual) []recon.Drift {
	var out []recon.Drift
	for k, r := range a.Rules {
		if a.Owned[k] || r.Proto == protoKernel || (r.UID != "" && r.Pref >= bandUpdaterLo && r.Pref <= bandUpdaterHi) {
			continue
		}
		out = append(out, recon.Drift{Object: "rule " + k, Field: "present", Want: "not in the config", Got: "present, protocol " + strconv.Itoa(int(r.Proto))})
	}
	return out
}

// checkWithdrawn says, by interface and family, which defaults a check has taken out now: the
// interface has a default in main with a check on a hop by it, and no hop by it of any default in main
// is in, as the checks' verdicts have it, the same states routes take (A-1751). A default the kernel
// learned by itself, with no check, counts as in.
func (k *Kernel) checkWithdrawn(e *schema.Effective) map[string]map[int]bool {
	var states map[string]string
	if k.checks != nil {
		if cd, err := (&Checks{}).Desired(e); err == nil {
			states = k.checks.verdicts(cd.(ChecksDesired).Specs)
		}
	}
	checked, in := map[string]map[int]bool{}, map[string]map[int]bool{}
	mark := func(m map[string]map[int]bool, dev string, fam int) {
		if m[dev] == nil {
			m[dev] = map[int]bool{}
		}
		m[dev][fam] = true
	}
	for _, r := range ipfam.EffRoutes(e) {
		if !r.Enabled() || !r.Get("type").IsWord("unicast") || !r.Get("routing-table").IsWord("main") {
			continue
		}
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || dst.Bits() != 0 {
			continue
		}
		fam := familyInt(dst.Addr())
		anyMode := r.Get("check-mode").Str() == "any"
		for _, it := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(it.Str())
			if dev == "" {
				dev = routing.InterfaceOf(e.Config, it.Str())
			}
			if dev == "" {
				continue
			}
			var cs []string
			if c := r.Get("check").Str(); c != "" {
				cs = append(cs, c)
			}
			if r.Get("check-gateway").IsWord("icmp") && a.IsValid() {
				cs = append(cs, implicitCheck(r.ID, it.Str()))
			}
			if len(cs) == 0 {
				mark(in, dev, fam)
				continue
			}
			mark(checked, dev, fam)
			up := !anyMode
			for _, c := range cs {
				if anyMode && states[c] == "up" {
					up = true
				}
				if !anyMode && states[c] != "up" {
					up = false
				}
			}
			if up {
				mark(in, dev, fam)
			}
		}
	}
	k.routeMu.Lock()
	for dev, fams := range k.defaults {
		for fam := range fams {
			mark(in, dev, fam)
		}
	}
	k.routeMu.Unlock()
	out := map[string]map[int]bool{}
	for dev, fams := range checked {
		for fam := range fams {
			if !in[dev][fam] {
				mark(out, dev, fam)
			}
		}
	}
	return out
}

// returnHop is one interface's default route, for its managed table.
type returnHop struct {
	HopSpec
	Onlink bool
	// Dynamic is a hop from a runtime owner's row or the kernel's own default, which comes and
	// goes with its owner, as RouteSpec.Dynamic has it.
	Dynamic bool
}

// settingsRowFor finds an interface's per-interface settings row of a family (4 or 6, A-5216).
func settingsRowFor(c *schema.Config, name string, fam int) (schema.Row, bool) {
	path := ipcfg.SettingsInterface.Path
	if fam == 6 {
		path = ipcfg.SettingsInterface6.Path
	}
	for _, r := range c.Rows(path) {
		if r.Get("interface").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// familyReturnMode reads a family's return-path for an interface, auto if it has no row of that family.
func familyReturnMode(c *schema.Config, name string, fam int) string {
	if r, ok := settingsRowFor(c, name, fam); ok {
		if m := r.Get("return-path").Str(); m != "" && !r.Get("disabled").Bool() {
			return m
		}
	}
	return "auto"
}

// returnMode is an interface's return-path as one word, for what decides it per interface: routes only when both
// families say routes, same-interface when either does, else auto. Each family then pins only by its own row's
// word (returnFamilies).
func returnMode(c *schema.Config, name string) string {
	m4, m6 := familyReturnMode(c, name, 4), familyReturnMode(c, name, 6)
	switch {
	case m4 == "same-interface" || m6 == "same-interface":
		return "same-interface"
	case m4 == "routes" && m6 == "routes":
		return "routes"
	}
	return "auto"
}

// returnFamilies says which families of a pinned interface pin (A-5216): a family whose row says routes follows
// the routing table, and one whose row says auto pins only when the interface is pinned by auto or by the other
// family's same-interface and auto would pin it, as before the split.
func returnFamilies(c *schema.Config, name string, autoPins bool) (unpinned [2]bool) {
	for i, fam := range []int{4, 6} {
		switch familyReturnMode(c, name, fam) {
		case "routes":
			unpinned[i] = true
		case "auto":
			unpinned[i] = !autoPins
		}
	}
	return unpinned
}

// learnedStays says whether an interface that once learned a default stays on record as a WAN. A
// dead WAN stays, as its table has to hold its blackhole (A-50). It goes when it couldn't learn
// another, as its link is here and accept_ra is off, or when it can't come back: its link is gone
// and no row names it.
func learnedStays(linkHere bool, acceptRA string, namedByConfig bool) bool {
	if linkHere {
		return acceptRA != "0"
	}
	return namedByConfig
}

// configInterfaceNames is every interface name the config's interface rows give, and the names
// /ip/settings/interface rows are for.
func configInterfaceNames(c *schema.Config) map[string]bool {
	out := map[string]bool{}
	add := func(v string) {
		if v != "" {
			out[v] = true
		}
	}
	for _, path := range []string{iface.Ethernet.Path, iface.VLAN.Path, iface.Bridge.Path, iface.Bond.Path, "/interface/loopback", iface.Veth.Path, iface.USBTether.Path,
		"/interface/gre", "/interface/ipip", "/interface/sit", "/interface/vxlan", "/interface/wireguard", "/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, r := range c.Rows(path) {
			add(r.Get("name").Str())
			add(r.Get("default-name").Str())
			add(r.Get("peer-name").Str())
		}
	}
	for _, path := range []string{ipcfg.SettingsInterface.Path, ipcfg.SettingsInterface6.Path} {
		for _, r := range c.Rows(path) {
			add(r.Get("interface").Str())
		}
	}
	return out
}

// dynamicDefaults is the kernel's own default routes, by interface and family: a router
// advertisement's, a DHCP client's, or BGP's or OSPF's through BIRD. IDsNeeded refreshes it.
// Desired only reads it.
type dynamicDefaults map[string]map[int]netip.Addr

// learnedDefault says whether a kernel route is a default another writer learned for an
// interface: in main, from a router advertisement, a DHCP client or BIRD. return-path=auto counts
// them as it counts rows, as settings/routing.md has it: a default route in any table. BIRD's
// counted since the multi-WAN lab found a WAN2 with a static default and a WAN1 with BGP's had
// nothing pinned, so WAN2's inbound connections were answered by WAN1 and dropped (T-MWAN-5).
func learnedDefault(r *KernelRoute) bool {
	if r.Table != tableMain || r.Dst.Bits() != 0 || len(r.Hops) == 0 || r.Hops[0].Dev == "" {
		return false
	}
	return r.Proto == protoRA || r.Proto == protoDHCP || r.Proto == protoBird
}

// returnInterfaces says which interfaces are pinned, and why (D-74). auto needs more than one
// interface with a default route. With one, nothing at all is compiled.
func returnInterfaces(c *schema.Config, dyn dynamicDefaults) map[string]string {
	seen := map[string]bool{}
	for _, n := range routing.DefaultInterfaces(c) {
		seen[n] = true
	}
	for n := range dyn {
		seen[n] = true
	}
	count := 0
	for n := range seen {
		if returnMode(c, n) != "routes" {
			count++
		}
	}
	out := map[string]string{}
	for n := range seen {
		if returnMode(c, n) == "auto" && count > 1 {
			out[n] = strconv.Itoa(count) + " interfaces have a default route, so replies are pinned to the one a connection arrived on"
		}
	}
	for n := range configInterfaceNames(c) {
		if returnMode(c, n) == "same-interface" {
			out[n] = "return-path=same-interface"
		}
	}
	return out
}

// returnAutoPins says auto pins: more than one interface has a default route and doesn't say routes.
func returnAutoPins(c *schema.Config, dyn dynamicDefaults) bool {
	seen := map[string]bool{}
	for _, n := range routing.DefaultInterfaces(c) {
		seen[n] = true
	}
	for n := range dyn {
		seen[n] = true
	}
	count := 0
	for n := range seen {
		if returnMode(c, n) != "routes" {
			count++
		}
	}
	return count > 1
}

func returnOwner(iface string, fam int) string { return "return:" + iface + ":" + strconv.Itoa(fam) }

// IDsNeeded implements recon.IDNeeder: a table per pinned interface per family, and a mark. A rename
// of the interface is a new owner, as it's a new name everywhere that matters.
func (s *Routes) IDsNeeded(c *schema.Config) map[schema.PoolName][]string {
	var names, running map[string]bool
	dyn := s.k.refreshDefaults(func(n string) bool {
		if names == nil {
			names = configInterfaceNames(c)
		}
		if names[n] {
			return true
		}
		// A config handed here may be a candidate, a dry run's or a view's. What it leaves out is not
		// gone until the running config leaves it out too, so a WAN is let go of only then.
		if running == nil {
			running = map[string]bool{}
			if f := s.k.RunningConfig; f != nil {
				if rc := f(); rc != nil {
					running = configInterfaceNames(rc)
				}
			}
		}
		return running[n]
	})
	out := map[schema.PoolName][]string{}
	for n := range returnInterfaces(c, dyn) {
		out[schema.PoolTable] = append(out[schema.PoolTable], returnOwner(n, 4), returnOwner(n, 6))
		out[schema.PoolRoutingMark] = append(out[schema.PoolRoutingMark], "return:"+n)
		out[schema.PoolReturn] = append(out[schema.PoolReturn], "return:"+n)
	}
	// A strict L2TP underlay's own table (A-751).
	for _, r := range underlayClients(c) {
		out[schema.PoolTable] = append(out[schema.PoolTable], underlayOwner(r.ID))
	}
	return out
}

// ReturnSpecs compiles the return path. Pure: it reads the config, and what's in k.defaults. The
// firewall uses this too, so it marks what the rules here expect.
func (k *Kernel) ReturnSpecs(e *schema.Effective) []ReturnSpec {
	k.routeMu.Lock()
	dyn := k.defaults
	k.routeMu.Unlock()
	wanted := returnInterfaces(e.Config, dyn)
	autoPins := returnAutoPins(e.Config, dyn)
	names := make([]string, 0, len(wanted))
	for n := range wanted {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []ReturnSpec
	for _, n := range names {
		t4, ok4 := e.ID(schema.PoolTable, returnOwner(n, 4))
		t6, ok6 := e.ID(schema.PoolTable, returnOwner(n, 6))
		m, okm := e.ID(schema.PoolRoutingMark, "return:"+n)
		slot, oks := e.ID(schema.PoolReturn, "return:"+n)
		if !ok4 || !ok6 || !okm || !oks {
			continue // not given numbers yet: the next pass has them
		}
		spec := ReturnSpec{Iface: n, Table4: t4, Table6: t6, Mark: schema.Pools[schema.PoolRoutingMark].Encode(m), Slot: slot, Why: wanted[n],
			unpinned: returnFamilies(e.Config, n, autoPins)}
		// Its own addresses, an addon's published ones too, as a VPN tunnel's are (A-785).
		for _, a := range ipfam.EffAddresses(e) {
			if !a.Enabled() || WaitsForPool(a) || a.Get("interface").Str() != n { // a pool row's host part is a placeholder
				continue
			}
			if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && !p.Addr().IsLinkLocalUnicast() && spec.Pins(familyInt(p.Addr())) {
				spec.Own = append(spec.Own, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
			}
		}
		slices.SortFunc(spec.Own, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		spec.Own = slices.Compact(spec.Own)
		for _, fam := range []int{4, 6} {
			r, ok := settingsRowFor(e.Config, n, fam)
			if !ok || r.Get("disabled").Bool() || !spec.Pins(fam) {
				continue
			}
			for _, it := range r.Get("routed-prefix").Items() {
				if p, err := netip.ParsePrefix(it.Str()); err == nil && !announcedOverlaps(e, p) {
					spec.Sources = append(spec.Sources, p)
				}
			}
		}
		for _, w := range wayOutRules(e) {
			if !allIn(w.Devs, []string{n}) {
				continue
			}
			for _, r := range w.Ranges {
				for _, p := range rangePrefixes(r) {
					if !announcedOverlaps(e, p) {
						spec.Translated = append(spec.Translated, p)
					}
				}
			}
		}
		// A delegation's null route is the DHCPv6 client's row in the layer, owned by its interface.
		for _, r := range ipfam.EffRoutes(e) {
			if r.Owner != "/ipv6/dhcp-client "+n || !r.Get("type").IsWord("unreachable") {
				continue
			}
			if p, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil {
				spec.Delegated = append(spec.Delegated, p.Masked())
			}
		}
		out = append(out, spec)
	}
	return out
}

// returnHop finds an interface's default route. A row wins over what the kernel learned, the
// lowest distance among rows, and main among equals. No row and nothing learned means the table
// holds only its terminal, so replies are dropped rather than leaving another way.
func (k *Kernel) returnHop(e *schema.Effective, name string, fam int) (returnHop, bool) {
	var best returnHop
	found := false
	bestDist, bestMain := int64(0), false
	for _, r := range ipfam.EffRoutes(e) {
		if !r.Enabled() || !r.Get("type").IsWord("unicast") {
			continue
		}
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || dst.Bits() != 0 || familyInt(dst.Addr()) != fam {
			continue
		}
		dist := r.Get("distance").Int()
		main := r.Get("routing-table").IsWord("main")
		for _, it := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(it.Str())
			if dev == "" {
				dev = routing.InterfaceOf(e.Config, it.Str())
			}
			if dev != name {
				continue
			}
			if !found || dist < bestDist || dist == bestDist && main && !bestMain {
				best = returnHop{HopSpec: HopSpec{Addr: a, Dev: dev, Weight: 1}, Onlink: r.Get("onlink").Bool(), Dynamic: r.Owner != ""}
				found, bestDist, bestMain = true, dist, main
			}
		}
	}
	if found {
		return best, true
	}
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	if gw, ok := k.defaults[name][fam]; ok {
		return returnHop{HopSpec: HopSpec{Addr: gw, Dev: name, Weight: 1}, Dynamic: true}, true
	}
	return returnHop{}, false
}
