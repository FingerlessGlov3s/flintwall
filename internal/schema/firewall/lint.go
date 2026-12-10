package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/schema/routing"
)

// AliasInfo says what lint can't see from config alone: an alias's live contents. Commit-time lint
// has none, and counts what's in the config. The matrix passes the control plane's.
type AliasInfo interface {
	// Families returns how many ranges of each family an alias holds, and whether it knows.
	Families(alias string) (v4, v6 int, known bool)
}

// Lint is the whole-config rule, run in step 3 of the pipeline.
func Lint(c *schema.LintCheck) {
	for _, p := range Check(c.Config, c.Previous, c.Source, nil) {
		if p.Severity == schema.SevError {
			c.Error(p)
		} else {
			c.Warn(p)
		}
	}
}

type lintState struct {
	c, prev *schema.Config
	info    AliasInfo
	names   map[string]string
	// shadowIdx is built by the first shadow check, over the enabled rules in order.
	shadowIdx *shadowIndex
	// aliasIdx is built by the first alias lookup: the aliases by name, what uses each, and the
	// entry rows of each, in one pass over the config rather than one for each alias.
	aliasIdx *aliasIndex
	out      []schema.Problem
}

func (l *lintState) warn(code, path, id, field, rule, msg string) {
	l.out = append(l.out, schema.Problem{Severity: schema.SevWarning, Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

func (l *lintState) err(code, path, id, field, rule, msg string) {
	l.out = append(l.out, schema.Problem{Severity: schema.SevError, Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

// Check returns every firewall finding on a config. It's a pure function, for commit and matrix.
func Check(c, prev *schema.Config, source string, info AliasInfo) []schema.Problem {
	l := &lintState{c: c, prev: prev, info: info, names: ZoneNames(c)}
	l.zones()
	l.policies()
	l.shapedOffload()
	l.rules()
	l.nat()
	l.marks()
	l.aliases()
	l.services()
	l.timeouts()
	l.helpers()
	l.returnPath()
	l.tunnels()
	l.wanToManagement()
	l.mgmtDefault()
	l.tableSize()
	l.masqNoAddress()
	l.natIPv4Only()
	l.lockout(source)
	return l.out
}

func enabled(rows []schema.Row) []schema.Row {
	return slices.DeleteFunc(slices.Clone(rows), func(r schema.Row) bool { return r.Get("disabled").Bool() })
}

func (l *lintState) zones() {
	seen := map[string]string{}
	for _, r := range enabled(l.c.Rows(ZonePath)) {
		name := r.Get("name").Str()
		for _, it := range r.Get("interfaces").Items() {
			if other, dup := seen[it.Str()]; dup {
				l.err("E-FW-01", ZonePath, r.ID, "interfaces", "two-zones", fmt.Sprintf("interface %q is in both zone %q and zone %q. An interface can be in only one zone", it.Str(), other, name))
			}
			seen[it.Str()] = name
		}
		if a := r.Get("management-src-alias").Str(); a != "" && !l.aliasExists(a) {
			l.err("E-FW-38", ZonePath, r.ID, "management-src-alias", "unknown", "there's no alias called "+a)
		}
	}
	// A warning for what the config defines. A port with no row is only known to the kernel, and
	// the matrix lists those.
	var ifs []string
	for n := range iface.Names(l.c) {
		ifs = append(ifs, n)
	}
	// A PPPoE or L2TP client's session interface has an address from its peer, and no address row.
	for n := range ppp.Names(l.c) {
		if !slices.Contains(ifs, n) {
			ifs = append(ifs, n)
		}
	}
	for _, r := range enabled(ipfam.Addresses(l.c)) {
		if n := r.Get("interface").Str(); !slices.Contains(ifs, n) {
			ifs = append(ifs, n)
		}
	}
	sort.Strings(ifs)
	members := PortMembers(l.c)
	// The HA sync link is in the built-in zone ha-sync, with its own rows (settings/ha.md).
	if r, ok := l.c.Row("/system/ha", schema.SingletonID); ok && !r.Flag("disabled", true) {
		if s, ok := l.c.Row("/system/ha/sync", schema.SingletonID); ok && s.Get("interface").Str() != "" {
			members[s.Get("interface").Str()] = true
		}
	}
	for _, n := range ifs {
		if _, ok := seen[n]; !ok && n != "lo" && !members[n] {
			l.warn("W-FW-01", ZonePath, "", "interfaces", "unzoned", fmt.Sprintf("interface %q is in no zone. All traffic through it is denied. A zone alone won't let traffic through: each pair needs a rule or an accepting policy, and that includes between a zone's own interfaces", n))
		}
	}
}

func (l *lintState) policies() {
	seen := map[Pair]bool{}
	settingsOffload := Get(&Settings, singleton(l.c, SetPath), "flow-offload").Str() != "no"
	for _, r := range enabled(l.c.Rows(PolicyPath)) {
		p := Pair{zoneWord(l.names, r.Get("from")), zoneWord(l.names, r.Get("to"))}
		if seen[p] {
			l.err("E-FW-03", PolicyPath, r.ID, "from", "duplicate", "there's already a row for "+p.String())
		}
		seen[p] = true
		stateless := r.Get("tracking").Str() == "stateless"
		if stateless {
			rev, has := PolicyRow(l.c, p.Reverse())
			if !has || rev.Get("tracking").Str() != "stateless" {
				l.warn("W-FW-03", PolicyPath, r.ID, "tracking", "mismatched", fmt.Sprintf("zone pair %s -> %s is stateless but %s -> %s is stateful. Replies will be tracked as new connections. Set tracking=stateless on %s -> %s", p.From, p.To, p.To, p.From, p.To, p.From))
			}
			if has && Get(&Policy, rev, "default-action").Str() != "accept" && !l.hasAccept(p.Reverse()) {
				l.warn("W-FW-04", PolicyPath, r.ID, "tracking", "no-reverse", fmt.Sprintf("zone pair %s -> %s is stateless and %s -> %s has no accept rule. Replies will be denied. Add rules in both directions, or use both-directions", p.From, p.To, p.To, p.From))
			}
			l.statelessRoutes(r, p)
		}
		if Get(&Policy, r, "offload").Bool() {
			if !settingsOffload {
				l.warn("W-FW-26", PolicyPath, r.ID, "offload", "no-effect", "offload=yes does nothing while flow-offload is no in /firewall/settings")
			}
			if !Get(&Policy, r, "implicit-established").Bool() {
				l.warn("W-FW-26", PolicyPath, r.ID, "offload", "no-established", "offload=yes does nothing with implicit-established no: a flow in the flowtable would skip the rows that decide it")
			}
			if Get(&Policy, r, "established-pin").Bool() && l.isKillSwitch(p) {
				l.warn("W-FW-07", PolicyPath, r.ID, "offload", "kill-switch", fmt.Sprintf("zone pair %s -> %s has offload and established-pin on. Offloaded packets skip the pin check, and a flow sent over PPPoE or a bridge is not torn down by a route change. Set offload=no for a strict kill switch", p.From, p.To))
			}
		}
	}
}

// isKillSwitch says a pair's from zone has a /routing/rule that can't fall through, as that's what
// makes it one.
func (l *lintState) isKillSwitch(p Pair) bool {
	for _, r := range enabled(l.c.Rows("/routing/rule")) {
		if r.Get("action").Str() != "lookup-only-in-table" {
			continue
		}
		if n := r.Get("interface").Str(); n != "" {
			if z, ok := ZoneOf(l.c, n); ok && z == p.From {
				return true
			}
		}
	}
	return false
}

// statelessRoutes warns about what the stateless classifier can't see (W-FW-05, E-FW-11, W-FW-40).
func (l *lintState) statelessRoutes(row schema.Row, p Pair) {
	for _, r := range enabled(l.c.Rows("/routing/rule")) {
		var selector string
		switch {
		case !r.Get("interface").IsZero():
			selector = "an input interface"
		case !r.Get("dst-port").IsZero() || !r.Get("src-port").IsZero():
			selector = "a port"
		}
		if selector != "" {
			l.warn("W-FW-05", PolicyPath, row.ID, "tracking", "classifier", fmt.Sprintf("zone pair %s -> %s is stateless, but rule %s selects on %s, which the stateless classifier cannot see. Some traffic may be denied as stateless-miss or untracked-drop", p.From, p.To, r.ID, selector))
		}
	}
	for _, r := range enabled(ipfam.Routes(l.c)) {
		zones := map[string]bool{}
		items := r.Get("gateway").Items()
		if len(items) < 2 {
			continue
		}
		for _, g := range items {
			_, dev := schema.SplitGateway(g.Str())
			if dev == "" {
				continue
			}
			if z, ok := ZoneOf(l.c, dev); ok {
				zones[z] = true
			}
		}
		if len(zones) > 1 && zones[p.To] {
			l.err("E-FW-11", PolicyPath, row.ID, "tracking", "ecmp", fmt.Sprintf("zone pair %s -> %s is stateless, and route %s spans more than one zone, so the classifier can't predict the real next hop", p.From, p.To, r.ID))
		}
	}
	for _, zone := range []string{p.From, p.To} {
		for _, r := range enabled(l.c.Rows("/ip/settings/interface")) {
			if z, ok := ZoneOf(l.c, r.Get("interface").Str()); ok && z == zone && r.Get("rp-filter").Str() == "strict" {
				l.warn("W-FW-40", PolicyPath, row.ID, "tracking", "rp-filter", fmt.Sprintf("%s is in stateless pair %s -> %s, and strict rp_filter drops the asymmetric paths these pairs often have", r.Get("interface").Str(), p.From, p.To))
			}
		}
	}
}

func (l *lintState) hasAccept(p Pair) bool {
	for _, r := range enabled(l.c.Rows(RulePath)) {
		if !slices.Contains(l.rowPairsMirror(r), p) {
			continue
		}
		if Get(&Rule, r, "action").Str() == "accept" {
			return true
		}
	}
	return false
}

func (l *lintState) rowPairsMirror(r schema.Row) []Pair {
	out := RowPairs(l.c, r)
	if Get(&Rule, r, "both-directions").Bool() {
		for _, p := range RowPairs(l.c, r) {
			out = append(out, p.Reverse())
		}
	}
	return out
}

func (l *lintState) rules() {
	seenNames := map[string]bool{}
	rows := enabled(l.c.Rows(RulePath))
	for i, r := range rows {
		if n := r.Get("name").Str(); n != "" {
			if seenNames[n] {
				l.err("E-FW-39", RulePath, r.ID, "name", "duplicate", "another rule has the name "+n)
			}
			seenNames[n] = true
		}
		for _, field := range []string{"src-alias", "dst-alias"} {
			l.checkAliasRef(RulePath, r, field)
		}
		for _, field := range []string{"add-src-to-alias", "add-dst-to-alias"} {
			if a := r.Get(field).Str(); a != "" {
				if !l.aliasExists(a) {
					l.err("E-FW-38", RulePath, r.ID, field, "unknown", "there's no alias called "+a)
				} else if l.aliasType(a) != "host" {
					l.err("E-FW-37", RulePath, r.ID, field, "not-host", field+" can only target a host alias")
				}
			}
		}
		l.checkServiceRef(RulePath, r)
		l.shadow(rows, i)
		action := Get(&Rule, r, "action").Str()
		pairs := RowPairs(l.c, r)
		if action == "drop" || action == "reject" {
			l.familyGap(rows, i, pairs)
		}
		if action == "accept" {
			l.acceptChecks(r, pairs)
		}
		if Get(&Rule, r, "track").Str() == "yes" {
			mirrored := Get(&Rule, r, "both-directions").Bool()
			for _, p := range pairs {
				if !mirrored && !l.hasTrackYes(rows, p.Reverse()) {
					l.warn("W-FW-09", RulePath, r.ID, "track", "no-reverse", fmt.Sprintf("track=yes here needs a track=yes rule in %s -> %s, or replies are notracked and the flow breaks", p.To, p.From))
				}
			}
		}
		l.aboveTrackNo(rows, i, pairs)
		l.familyMix(r, action)
		l.geoInternal(r, pairs)
	}
}

// aboveTrackNo is W-FW-47: a row above a track=no row that needs a connection, which what's under that
// row won't have. So it doesn't apply to that traffic, where the list reads as if it does.
func (l *lintState) aboveTrackNo(rows []schema.Row, i int, pairs []Pair) {
	r := rows[i]
	if Get(&Rule, r, "track").Str() == "no" {
		return
	}
	needs := StatefulMatches(r.Get)
	if len(needs) == 0 {
		return
	}
	for _, below := range rows[i+1:] {
		if Get(&Rule, below, "track").Str() != "no" {
			continue
		}
		bp := RowPairs(l.c, below)
		for _, p := range pairs {
			if slices.Contains(bp, p) && !Stateless(l.c, p) {
				l.warn("W-FW-47", RulePath, r.ID, needs[0], "above-track-no", fmt.Sprintf("rule %s needs a connection, as it matches on %s, and rule %s below it is track=no in %s, so it can't apply to that rule's untracked traffic", rowName(r), needs[0], rowName(below), p))
				return
			}
		}
	}
}

func (l *lintState) hasTrackYes(rows []schema.Row, p Pair) bool {
	return slices.ContainsFunc(rows, func(r schema.Row) bool {
		return Get(&Rule, r, "track").Str() == "yes" && slices.Contains(l.rowPairsMirror(r), p)
	})
}

func (l *lintState) aliasRow(name string) (schema.Row, bool) {
	r, ok := l.aliasIndex().rows[name]
	return r, ok
}

func (l *lintState) aliasIndex() *aliasIndex {
	if l.aliasIdx == nil {
		l.aliasIdx = buildAliasIndex(l.c)
	}
	return l.aliasIdx
}

// aliasIndex is what the alias checks look up, made in one pass over a config (A-2932).
type aliasIndex struct {
	rows    map[string]schema.Row   // by name: the first in Rows order
	refs    map[string][]string     // what uses each alias, as AliasReferrers lists it
	entries map[string][]schema.Row // the /firewall/alias-entry rows of each alias, in Rows order
}

func buildAliasIndex(c *schema.Config) *aliasIndex {
	x := &aliasIndex{rows: map[string]schema.Row{}, refs: map[string][]string{}, entries: map[string][]schema.Row{}}
	aliases := c.Rows(AliasPath)
	for _, r := range aliases {
		if n := r.Get("name").Str(); !x.hasRow(n) {
			x.rows[n] = r
		}
	}
	// A row that names an alias in several fields is one user of it.
	use := func(names []string, what string) {
		for i, n := range names {
			if !slices.Contains(names[:i], n) {
				x.refs[n] = append(x.refs[n], what)
			}
		}
	}
	for _, p := range []struct{ path, word string }{{RulePath, "rule"}, {NATPath, "NAT rule"}, {ManglePath, "mangle row"}} {
		for _, r := range enabled(c.Rows(p.path)) {
			var names []string
			for _, n := range []string{"src-alias", "dst-alias", "add-src-to-alias", "add-dst-to-alias"} {
				names = append(names, strings.TrimPrefix(r.Get(n).Str(), "!"))
			}
			use(names, p.word+" "+rowName(r))
		}
	}
	for _, r := range aliases {
		var names []string
		for _, m := range r.Get("members").Items() {
			names = append(names, m.Str())
		}
		use(names, "alias "+r.Get("name").Str())
	}
	for _, r := range enabled(c.Rows(ZonePath)) {
		use([]string{r.Get("management-src-alias").Str()}, "zone "+r.Get("name").Str())
	}
	for _, e := range c.Rows(EntryPath) {
		a := e.Get("alias").Str()
		x.entries[a] = append(x.entries[a], e)
	}
	return x
}

func (x *aliasIndex) hasRow(name string) bool {
	_, ok := x.rows[name]
	return ok
}

func (l *lintState) aliasExists(name string) bool {
	_, ok := l.aliasRow(name)
	return ok
}

func (l *lintState) aliasType(name string) string {
	r, _ := l.aliasRow(name)
	return r.Get("type").Str()
}

func (l *lintState) checkAliasRef(path string, r schema.Row, field string) {
	v := strings.TrimPrefix(r.Get(field).Str(), "!")
	if v != "" && !l.aliasExists(v) {
		l.err("E-FW-38", path, r.ID, field, "unknown", "there's no alias called "+v+". It was removed, or never existed")
	}
}

func (l *lintState) checkServiceRef(path string, r schema.Row) {
	for _, field := range []string{"dst-service", "src-service"} {
		for _, it := range r.Get(field).Items() {
			if _, u := serviceProblem(l.c, it.Str(), nil); u != "" {
				l.err("E-FW-41", path, r.ID, field, "unknown", "there's no service called "+u)
			}
		}
	}
}

// timeouts checks every ct-timeout-policy reference (A-171). E-FW-45: no such policy. E-FW-46: two in
// one list that could both apply to one connection, as only the last would. E-FW-47: where there's no
// connection to set it on. W-FW-52: a disabled policy, which sets nothing. W-FW-53: one that can't
// apply to anything the rule matches.
func (l *lintState) timeouts() {
	check := func(path string, r schema.Row, pairs []Pair, ruleProtos []string, ruleFam string) {
		type key struct{ proto, fam string }
		seen := map[key]string{}
		for _, it := range r.Get("ct-timeout-policy").Items() {
			name := it.Str()
			pol, ok := TimeoutPolicy(l.c, name)
			if !ok {
				l.err("E-FW-45", path, r.ID, "ct-timeout-policy", "unknown", "there's no timeout policy called "+name)
				continue
			}
			if pol.Get("disabled").Bool() {
				l.warn("W-FW-52", path, r.ID, "ct-timeout-policy", "disabled", "timeout policy "+name+" is disabled, so this sets no timeouts, and /firewall/conntrack's apply")
				continue
			}
			proto := Get(&CTTimeout, pol, "protocol").Str()
			fam := Get(&CTTimeout, pol, "l3proto").Str()
			for _, f := range []string{"ipv4", "ipv6"} {
				if fam != "both" && fam != f {
					continue
				}
				if other, dup := seen[key{proto, f}]; dup {
					l.err("E-FW-46", path, r.ID, "ct-timeout-policy", "overlap", fmt.Sprintf("timeout policies %s and %s are both for %s on %s, and a connection can only have one", other, name, proto, f))
				}
				seen[key{proto, f}] = name
			}
			if len(ruleProtos) > 0 && !slices.Contains(ruleProtos, proto) {
				l.warn("W-FW-53", path, r.ID, "ct-timeout-policy", "protocol", "timeout policy "+name+" is for "+proto+", which this rule doesn't match, so it does nothing")
			}
			if ruleFam != "both" && fam != "both" && ruleFam != fam {
				l.warn("W-FW-53", path, r.ID, "ct-timeout-policy", "family", "timeout policy "+name+" is for "+fam+", and this rule is "+ruleFam+", so it does nothing")
			}
		}
		if r.Get("ct-timeout-policy").IsZero() {
			return
		}
		for _, p := range pairs {
			if Stateless(l.c, p) {
				l.err("E-FW-47", path, r.ID, "ct-timeout-policy", "stateless", fmt.Sprintf("%s -> %s is stateless, so there's no connection to set a timeout on", p.From, p.To))
			}
		}
	}
	names := ZoneNames(l.c)
	for _, p := range enabled(l.c.Rows(PolicyPath)) {
		pair := Pair{zoneWord(names, p.Get("from")), zoneWord(names, p.Get("to"))}
		check(PolicyPath, p, []Pair{pair}, nil, "both")
	}
	for _, r := range enabled(l.c.Rows(RulePath)) {
		if r.Get("ct-timeout-policy").IsZero() {
			continue
		}
		if a := Get(&Rule, r, "action").Str(); a != "accept" {
			l.err("E-FW-47", RulePath, r.ID, "ct-timeout-policy", "not-accept", "a timeout is for a connection this rule accepts, and it "+a+"s")
		}
		if Get(&Rule, r, "track").Str() == "no" {
			l.err("E-FW-47", RulePath, r.ID, "ct-timeout-policy", "untracked", "track=no means no connection, so there's nothing to set a timeout on")
		}
		var protos []string
		for _, it := range r.Get("protocol").Items() {
			if !strings.HasPrefix(it.Str(), "!") {
				protos = append(protos, it.Str())
			}
		}
		if !r.Get("dst-service").IsZero() || !r.Get("src-service").IsZero() {
			protos = nil // a service's protocols, which this doesn't work out
		}
		check(RulePath, r, RowPairs(l.c, r), protos, Get(&Rule, r, "family").Str())
	}
}

// matchFieldNames are what makes a rule narrower than its pair.
var matchFieldNames = []string{
	"src-address", "dst-address", "src-alias", "dst-alias", "orig-dst-address", "dst-address-type", "dst-interface", "protocol", "src-port", "dst-port",
	"dst-service", "src-service", "src-mac-address", "dscp", "tcp-flags", "tcp-mss", "icmp-type", "limit", "packet-mark", "routing-mark", "connection-mark", "connection-state",
	"connection-nat-state", "in-interface", "out-interface",
	"orig-src-address", "src-address-type", "ttl", "hop-limit", "packet-size", "nth", "random", "hash-split", "symmetric-hash", "ip-header",
	"ipv4-options", "priority", "connection-bytes", "connection-direction", "connection-type", "realm", "flow-label", "packet-type", "owner-user", "sctp-chunk",
	"dst-limit", "connection-limit", "time", "quota",
}

// unsureMatches can stop matching a packet that matched before, or match only some of a flow, so
// nothing they say covers another row.
var unsureMatches = []string{"limit", "nth", "random", "hash-split", "symmetric-hash", "dst-limit", "connection-limit", "connection-bytes", "time", "quota"}

// covers says a's matches are all met by anything b matches, by the same value or a wider list.
func covers(a, b schema.Row) bool {
	for _, n := range matchFieldNames {
		va, vb := a.Get(n), b.Get(n)
		if va.IsZero() {
			continue
		}
		if vb.IsZero() {
			return false
		}
		if slices.Contains(unsureMatches, n) || n == "tcp-flags" || n == "connection-nat-state" || n == "ip-header" || n == "ipv4-options" {
			return false // A limit can stop matching, and in these two lists every item has to hold
		}
		if strings.Contains(va.String()+vb.String(), "!") {
			return false // Negated items narrow each other: a wider list here is a narrower match
		}
		if va == vb {
			continue
		}
		ia, ib := strs(va.Items()), strs(vb.Items())
		if len(ia) == 0 || len(ib) == 0 {
			return false
		}
		for _, x := range ib {
			if !slices.Contains(ia, x) {
				return false
			}
		}
	}
	return true
}

// shadowIndex holds what the shadowed-rule check needs of each rule, worked out once: its pairs,
// its family and which match fields it sets. An earlier rule can only cover a later one if every
// field it sets is set in the later one, and only if it holds all of the later rule's pairs, so
// the earlier rules are kept by pair and then by the set of fields they match on. A later rule looks
// at the groups whose fields are a subset of its own, in one pair, instead of at every earlier rule.
type shadowIndex struct {
	pairs  [][]Pair
	fam    []string
	sig    []matchSig
	groups map[Pair]map[matchSig][]int // ascending row indexes
}

// matchSig is which of matchFieldNames a rule sets.
type matchSig [2]uint64 // room for 128 names; TestMatchSigRoom checks there are fewer

func (a matchSig) subsetOf(b matchSig) bool {
	for i := range a {
		if a[i]&^b[i] != 0 {
			return false
		}
	}
	return true
}

func (l *lintState) newShadowIndex(rows []schema.Row) *shadowIndex {
	x := &shadowIndex{
		pairs:  make([][]Pair, len(rows)),
		fam:    make([]string, len(rows)),
		sig:    make([]matchSig, len(rows)),
		groups: map[Pair]map[matchSig][]int{},
	}
	for i, r := range rows {
		x.pairs[i] = RowPairs(l.c, r)
		x.fam[i] = Get(&Rule, r, "family").Str()
		for n, name := range matchFieldNames {
			if !r.Get(name).IsZero() {
				x.sig[i][n/64] |= 1 << (n % 64)
			}
		}
		for _, p := range x.pairs[i] {
			g := x.groups[p]
			if g == nil {
				g = map[matchSig][]int{}
				x.groups[p] = g
			}
			g[x.sig[i]] = append(g[x.sig[i]], i)
		}
	}
	return x
}

// shadow warns when an earlier rule covers rows[i]; the first such rule in order is the one named.
func (l *lintState) shadow(rows []schema.Row, i int) {
	if l.shadowIdx == nil {
		l.shadowIdx = l.newShadowIndex(rows)
	}
	x := l.shadowIdx
	r := rows[i]
	pairs := x.pairs[i]
	if len(pairs) == 0 {
		return
	}
	best := -1
	for sig, idxs := range x.groups[pairs[0]] {
		if !sig.subsetOf(x.sig[i]) {
			continue
		}
		for _, j := range idxs {
			if j >= i || (best >= 0 && j >= best) {
				break
			}
			if ef := x.fam[j]; ef != "both" && ef != x.fam[i] {
				continue
			}
			if !covers(rows[j], r) {
				continue
			}
			if !all(pairs, func(p Pair) bool { return slices.Contains(x.pairs[j], p) }) {
				continue
			}
			best = j
			break
		}
	}
	if best >= 0 {
		l.warn("W-FW-12", RulePath, r.ID, "from", "shadowed", fmt.Sprintf("rule %s can never match, as rule %s, earlier in the same pair, already covers it", rowName(r), rowName(rows[best])))
	}
}

func all[T any](xs []T, f func(T) bool) bool {
	for _, x := range xs {
		if !f(x) {
			return false
		}
	}
	return true
}

func rowName(r schema.Row) string {
	if n := r.Get("name").Str(); n != "" {
		return n
	}
	return r.ID
}

// families says how many entries of each family an alias holds, as far as is known.
func (l *lintState) families(alias string) (v4, v6 int, known bool) {
	if l.info != nil {
		if a, b, ok := l.info.Families(alias); ok {
			return a, b, true
		}
	}
	return l.staticFamilies(alias, map[string]bool{})
}

func (l *lintState) staticFamilies(alias string, seen map[string]bool) (v4, v6 int, known bool) {
	if seen[alias] {
		return 0, 0, true
	}
	seen[alias] = true
	r, ok := l.aliasRow(alias)
	if !ok {
		return 0, 0, false
	}
	switch r.Get("type").Str() {
	case "host", "network":
		count := func(s string) {
			_, a, _, ok := schema.SplitAddrMatch(s)
			switch {
			case !ok:
				known = false // a hostname is whatever it resolves to
			case a.Is4():
				v4++
			default:
				v6++
			}
		}
		known = true
		for _, it := range r.Get("entries").Items() {
			count(it.Str())
		}
		for _, e := range l.aliasIndex().entries[alias] {
			if !e.Get("disabled").Bool() {
				count(e.Get("address").Str())
			}
		}
		return v4, v6, known
	case "dynamic-ipv6-host":
		return 0, 1, true
	case "nested":
		known = true
		for _, m := range r.Get("members").Items() {
			a, b, k := l.staticFamilies(m.Str(), seen)
			v4, v6 = v4+a, v6+b
			known = known && k
		}
		return v4, v6, known
	}
	return 0, 0, false
}

// familyGap is W-FW-10: a block on a list with nothing of one family, then a pass of that family.
func (l *lintState) familyGap(rows []schema.Row, i int, pairs []Pair) {
	r := rows[i]
	if Get(&Rule, r, "family").Str() != "both" {
		return
	}
	for _, side := range []string{"src", "dst"} {
		alias := r.Get(side + "-alias").Str()
		// Negated, an empty family matches all of it, so there's no hole: the rule blocks everything there.
		if alias == "" || strings.HasPrefix(alias, "!") {
			continue
		}
		v4, v6, known := l.families(alias)
		if !known || v4 > 0 && v6 > 0 || v4 == 0 && v6 == 0 {
			continue
		}
		missing, other := "IPv6", "IPv4"
		if v4 == 0 {
			missing, other = "IPv4", "IPv6"
		}
		for _, next := range rows[i+1:] {
			if Get(&Rule, next, "action").Str() != "accept" {
				continue
			}
			np := RowPairs(l.c, next)
			if !slices.ContainsFunc(pairs, func(p Pair) bool { return slices.Contains(np, p) }) {
				continue
			}
			if !next.Get(side+"-alias").IsZero() || !next.Get(side+"-address").IsZero() {
				continue
			}
			ff := Get(&Rule, next, "family").Str()
			if ff != "both" && ff != strings.ToLower(missing) {
				continue
			}
			p := pairs[0]
			l.warn("W-FW-10", RulePath, r.ID, side+"-alias", "family-gap", fmt.Sprintf(
				"Alias %q has no %s entries. Rule %q (%s -> %s) blocks these hosts on %s only, and rule %q then passes %s traffic to any. %s stays open. Add %s entries to the list, or set family=%s on rule %q if this is intended",
				alias, missing, rowName(r), p.From, p.To, other, rowName(next), missing, missing, missing, strings.ToLower(other), rowName(r)))
			return
		}
	}
}

// familyMix is W-FW-42: a rule on both families where its address match only has one family, on an
// accept as well as a block. The literal narrows it, which is what's asked, but say so.
func (l *lintState) familyMix(r schema.Row, action string) {
	if Get(&Rule, r, "family").Str() != "both" {
		return
	}
	for _, side := range []string{"src", "dst"} {
		alias := strings.TrimPrefix(r.Get(side+"-alias").Str(), "!")
		if alias == "" {
			continue
		}
		v4, v6, known := l.families(alias)
		if known && (v4 == 0) != (v6 == 0) && action == "accept" {
			fam := "IPv4"
			if v4 == 0 {
				fam = "IPv6"
			}
			l.warn("W-FW-42", RulePath, r.ID, side+"-alias", "one-family", fmt.Sprintf("alias %q only has %s entries, so rule %s applies to %s only", alias, fam, rowName(r), fam))
		}
	}
}

// acceptChecks are warnings only an accept deserves: W-FW-28 and W-FW-32.
func (l *lintState) acceptChecks(r schema.Row, pairs []Pair) {
	for _, side := range []string{"src", "dst"} {
		v := r.Get(side + "-alias").Str()
		if v == "" || strings.HasPrefix(v, "!") {
			continue
		}
		a, ok := l.aliasRow(v)
		if !ok {
			continue
		}
		if url := a.Get("url").Str(); url != "" || l.nestedHasFeed(v, map[string]bool{}) {
			if url == "" {
				url = "a feed among its members"
			}
			l.warn("W-FW-32", RulePath, r.ID, side+"-alias", "feed", fmt.Sprintf("rule %s accepts from %s, whose contents come from %s. Whoever controls that source can open this firewall", rowName(r), v, url))
		}
	}
}

func (l *lintState) nestedHasFeed(name string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	r, ok := l.aliasRow(name)
	if !ok {
		return false
	}
	if r.Get("url").Str() != "" {
		return true
	}
	for _, m := range r.Get("members").Items() {
		if l.nestedHasFeed(m.Str(), seen) {
			return true
		}
	}
	return false
}

// geoInternal is W-FW-33. An internal zone is one with no default route through it.
func (l *lintState) geoInternal(r schema.Row, pairs []Pair) {
	v := strings.TrimPrefix(r.Get("src-alias").Str(), "!")
	if v == "" {
		return
	}
	t := l.aliasType(v)
	if t != "geoip" && t != "bgp-asn" {
		return
	}
	for _, p := range pairs {
		if p.From != "self" && !l.zoneHasDefault(p.From) {
			l.warn("W-FW-33", RulePath, r.ID, "src-alias", "internal", fmt.Sprintf("private addresses have no country or AS number, so rule %s may not match what you expect from zone %s", rowName(r), p.From))
			return
		}
	}
}

func (l *lintState) zoneHasDefault(zone string) bool {
	for _, r := range enabled(ipfam.Routes(l.c)) {
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || dst.Bits() != 0 {
			continue
		}
		for _, g := range r.Get("gateway").Items() {
			_, dev := schema.SplitGateway(g.Str())
			if z, ok := ZoneOf(l.c, dev); ok && z == zone {
				return true
			}
		}
	}
	return false
}

func (l *lintState) nat() {
	rows := enabled(l.c.Rows(NATPath))
	seen := map[string]string{}
	for _, r := range rows {
		for _, field := range []string{"src-alias", "dst-alias"} {
			l.checkAliasRef(NATPath, r, field)
		}
		l.checkServiceRef(NATPath, r)
		for _, field := range []string{"in-zone", "out-zone"} {
			for _, it := range r.Get(field).Items() {
				z := strings.TrimPrefix(it.Str(), "!")
				if !slices.Contains(EnabledZones(l.c), z) {
					l.err("E-REF", NATPath, r.ID, field, "unknown", "there's no zone called "+z)
				}
			}
		}
		for _, field := range []string{"companion-from", "companion-to"} {
			if z := r.Get(field).Str(); z != "" && z != "self" && !slices.Contains(EnabledZones(l.c), z) {
				l.err("E-REF", NATPath, r.ID, field, "unknown", "there's no zone called "+z)
			}
		}
		l.natStateless(r)
		key := natMatchKey(r)
		action := Get(&NAT, r, "action").Str()
		target := action + "|" + r.Get("to-addresses").Str() + "|" + Get(&NAT, r, "to-ports").Str() + "|" + r.Get("outside-prefix").Str()
		if other, dup := seen[key]; dup && other != target {
			l.err("E-FW-21", NATPath, r.ID, "to-addresses", "conflict", "another rule has this exact match and a different target, so one could never apply")
		}
		seen[key] = target
		l.companion(r)
		if action == "dest-nat" {
			l.dnat(r)
			l.addonForward(r)
		}
	}
	l.shadowedCompanions(rows)
}

// shadowedCompanions is W-FW-63 (A-820): a forward with no companion that takes ports a later
// forward's companion would accept, to the same target, translates those connections itself, so
// the later companion, which takes only its own row's, doesn't let them in.
func (l *lintState) shadowedCompanions(rows []schema.Row) {
	forward := func(r schema.Row) bool {
		a := Get(&NAT, r, "action").Str()
		return a == "dest-nat" || a == "redirect"
	}
	for i, a := range rows {
		if !forward(a) || Get(&NAT, a, "companion-accept").Bool() {
			continue
		}
		for _, b := range rows[i+1:] {
			if !forward(b) || !Get(&NAT, b, "companion-accept").Bool() || !forwardsOverlap(a, b) {
				continue
			}
			l.warn("W-FW-63", NATPath, a.ID, "dst-port", "shadows-companion", fmt.Sprintf(
				"NAT rule %q has no companion, and translates ports of NAT rule %q to the same target ahead of it: %q's companion accepts only what %q translates, so these connections need a rule, or companion-accept here", rowName(a), rowName(b), rowName(b), rowName(b)))
			break
		}
	}
}

// forwardsOverlap says whether a connection could match both forwards' interface, protocol and
// ports, and go to the same target. A negated item is taken as overlapping, as lint doesn't guess.
func forwardsOverlap(a, b schema.Row) bool {
	if Get(&NAT, a, "family").Str() != Get(&NAT, b, "family").Str() || Get(&NAT, a, "action").Str() != Get(&NAT, b, "action").Str() {
		return false
	}
	ia, ib := a.Get("in-interface").Str(), b.Get("in-interface").Str()
	if ia != "" && ib != "" && ia != ib && !strings.HasPrefix(ia, "!") && !strings.HasPrefix(ib, "!") {
		return false
	}
	lists := func(field string, meet func(x, y string) bool) bool {
		xs, ys := a.Get(field).Items(), b.Get(field).Items()
		if len(xs) == 0 || len(ys) == 0 {
			return true
		}
		for _, x := range xs {
			for _, y := range ys {
				if strings.HasPrefix(x.Str(), "!") || strings.HasPrefix(y.Str(), "!") || meet(x.Str(), y.Str()) {
					return true
				}
			}
		}
		return false
	}
	if !lists("protocol", func(x, y string) bool { return x == y }) {
		return false
	}
	if !lists("dst-port", func(x, y string) bool {
		xl, xh, ok1 := PortRange(x)
		yl, yh, ok2 := PortRange(y)
		return !ok1 || !ok2 || xl <= yh && yl <= xh
	}) {
		return false
	}
	if Get(&NAT, a, "action").Str() == "redirect" {
		return true // both to the box itself
	}
	_, af, al, ok1 := schema.SplitAddrMatch(a.Get("to-addresses").Str())
	_, bf, bl, ok2 := schema.SplitAddrMatch(b.Get("to-addresses").Str())
	return ok1 && ok2 && af.Is4() == bf.Is4() && af.Compare(bl) <= 0 && bf.Compare(al) <= 0
}

func natMatchKey(r schema.Row) string {
	var b strings.Builder
	for _, n := range matchFieldNames {
		b.WriteString(n + "=" + r.Get(n).String() + ";")
	}
	for _, n := range []string{"in-zone", "out-zone", "family", "inside-prefix"} {
		b.WriteString(n + "=" + Get(&NAT, r, n).String() + ";")
	}
	dest := Get(&NAT, r, "action").Str() == "dest-nat" || Get(&NAT, r, "action").Str() == "redirect"
	fmt.Fprintf(&b, "dest=%v", dest)
	return b.String()
}

// natZones lists the zones a NAT row's interface and zone matches let through.
func (l *lintState) natZones(r schema.Row, ifField, zoneField string) []string {
	if v := r.Get(ifField).Str(); v != "" && !strings.HasPrefix(v, "!") {
		if z, ok := ZoneOf(l.c, v); ok {
			return []string{z}
		}
		return nil
	}
	if items := r.Get(zoneField).Items(); len(items) > 0 {
		var out []string
		for _, it := range items {
			if !strings.HasPrefix(it.Str(), "!") {
				out = append(out, it.Str())
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return EnabledZones(l.c)
}

func (l *lintState) natStateless(r schema.Row) {
	// An address match narrows it, so it might not apply. Lint can't tell, and doesn't guess.
	for _, n := range []string{"src-address", "src-alias", "dst-address", "dst-alias"} {
		if !r.Get(n).IsZero() {
			return
		}
	}
	if Get(&NAT, r, "action").Str() == "no-nat" {
		return
	}
	from := l.natZones(r, "in-interface", "in-zone")
	to := l.natZones(r, "out-interface", "out-zone")
	for _, a := range from {
		for _, b := range to {
			if Stateless(l.c, Pair{a, b}) {
				l.err("E-FW-05", NATPath, r.ID, "action", "stateless", fmt.Sprintf(
					"NAT rule %q can apply to stateless zone pair %s -> %s. Stateless traffic has no connection tracking, so NAT cannot translate it. Set tracking=stateful on that pair, or narrow the rule with in-zone, out-zone or an address match so it cannot apply", rowName(r), a, b))
				return
			}
		}
	}
}

// CompanionPair works out where a NAT rule's companion row goes, using what the config says.
func CompanionPair(c *schema.Config, r schema.Row, resolved func(netip.Addr) string) (Pair, bool) {
	from := r.Get("companion-from").Str()
	if from == "" {
		if v := r.Get("in-interface").Str(); v != "" && !strings.HasPrefix(v, "!") {
			from, _ = ZoneOf(c, v)
		} else if items := r.Get("in-zone").Items(); len(items) == 1 && !strings.HasPrefix(items[0].Str(), "!") {
			from = items[0].Str()
		}
	}
	to := r.Get("companion-to").Str()
	if to == "" {
		if _, first, _, ok := schema.SplitAddrMatch(r.Get("to-addresses").Str()); ok && resolved != nil {
			if dev := resolved(first); dev != "" {
				to, _ = ZoneOf(c, dev)
			}
		}
		if Get(&NAT, r, "action").Str() == "redirect" {
			to = "self"
		}
	}
	return Pair{from, to}, from != "" && to != ""
}

// CompanionLabelOwners lists the NAT rows that need a number from the companion-label pool: every
// row with companion-accept on, and every forward with hairpin=auto, whose masquerade takes only the
// connections its own hairpin line labelled. Disabled or not, so a row keeps its label while
// it's switched off (A-820).
func CompanionLabelOwners(c *schema.Config) []string {
	var out []string
	for _, r := range c.Rows(NATPath) {
		if Get(&NAT, r, "companion-accept").Bool() || Get(&NAT, r, "hairpin").Str() == "auto" {
			out = append(out, r.ID)
		}
	}
	return out
}

// ConfigRoute finds which interface reaches an address, from the addresses in a config alone.
func ConfigRoute(c *schema.Config) func(netip.Addr) string {
	return func(a netip.Addr) string {
		best, bits := "", -1
		for _, r := range enabled(ipfam.Addresses(c)) {
			p, err := netip.ParsePrefix(r.Get("address").Str())
			if err == nil && p.Masked().Contains(a) && p.Bits() > bits {
				best, bits = r.Get("interface").Str(), p.Bits()
			}
		}
		for _, r := range enabled(ipfam.Routes(c)) {
			p, err := netip.ParsePrefix(r.Get("dst-address").Str())
			if err != nil || !p.Masked().Contains(a) || p.Bits() <= bits || p.Bits() == 0 {
				continue
			}
			for _, g := range r.Get("gateway").Items() {
				if _, dev := schema.SplitGateway(g.Str()); dev != "" {
					best, bits = dev, p.Bits()
				}
			}
		}
		return best
	}
}

func (l *lintState) companion(r schema.Row) {
	if !Get(&NAT, r, "companion-accept").Bool() {
		return
	}
	if !r.Get("dst-service").IsZero() || !r.Get("src-service").IsZero() {
		l.err("E-FW-20", NATPath, r.ID, "companion-accept", "service", fmt.Sprintf("NAT rule %q has companion-accept on, and matches a service, which can't be matched once it's translated. Write its ports in dst-port", rowName(r)))
	}
	p, ok := CompanionPair(l.c, r, ConfigRoute(l.c))
	if !ok {
		side := "from"
		if p.From != "" {
			side = "to"
		}
		l.err("E-FW-20", NATPath, r.ID, "companion-accept", "ambiguous", fmt.Sprintf("NAT rule %q has companion-accept on, but %s is ambiguous. Set companion-%s", rowName(r), side, side))
		return
	}
	if row, has := PolicyRow(l.c, p); has && Get(&Policy, row, "default-action").Str() == "accept" {
		l.warn("W-FW-15", NATPath, r.ID, "companion-accept", "redundant", fmt.Sprintf("pair %s defaults to accept, so this companion row is redundant", p))
	}
}

// dnat holds the warnings about one port forward.
func (l *lintState) dnat(r schema.Row) {
	p, ok := CompanionPair(l.c, r, ConfigRoute(l.c))
	if !ok {
		return
	}
	if Get(&NAT, r, "hairpin").Str() == "auto" {
		same := Pair{p.To, p.To}
		// A pair with no row and an accepting rule does allow it: the rule makes it stateful, default drop.
		if row, has := PolicyRow(l.c, same); (!has || Get(&Policy, row, "default-action").Str() != "accept") && !l.hasAccept(same) {
			l.warn("W-FW-13", NATPath, r.ID, "hairpin", "no-allow", fmt.Sprintf("hairpin traffic appears as %s, which doesn't allow it", same))
		}
	}
	if !Get(&NAT, r, "companion-accept").Bool() {
		row, has := PolicyRow(l.c, p)
		if (!has || Get(&Policy, row, "default-action").Str() != "accept") && !l.hasAccept(p) {
			l.warn("W-FW-41", NATPath, r.ID, "to-addresses", "no-accept", fmt.Sprintf("NAT rule %q has no accept path: %s has no accept rule, and companion-accept is off", rowName(r), p))
		}
	}
	if !r.Get("dst-address").IsZero() {
		for _, it := range r.Get("dst-address").Items() {
			if _, first, _, ok := schema.SplitAddrMatch(it.Str()); ok {
				if dev := ConfigRoute(l.c)(first); dev != "" {
					if z, ok := ZoneOf(l.c, dev); ok && Stateless(l.c, Pair{p.From, z}) {
						l.warn("W-FW-06", NATPath, r.ID, "dst-address", "pre-nat", fmt.Sprintf("NAT rule %q matches destination %s, which routes to stateless pair %s -> %s. The classifier sees the address before NAT, so these packets get no connection tracking and NAT will not apply", rowName(r), it.Str(), p.From, z))
					}
				}
			}
		}
	}
	if l.isKillSwitch(Pair{p.To, p.From}) {
		l.warn("W-FW-37", NATPath, r.ID, "to-addresses", "kill-switch", fmt.Sprintf("a port forward from %s into %s, a zone behind a kill switch: its replies leave by that WAN, as the port forward asks", p.From, p.To))
	}
}

// markUses lists each named mark with its kind, for E-FW-27 and W-FW-43.
func (l *lintState) marks() {
	kinds := map[string]string{}
	first := map[string]string{}
	use := func(name, kind, where string) {
		name = strings.TrimPrefix(name, "!")
		if name == "" || name == "no-mark" {
			return
		}
		if k, ok := kinds[name]; ok && k != kind {
			l.err("E-FW-27", ManglePath, "", "", "two-kinds", fmt.Sprintf("mark %s is a %s mark in %s and a %s mark in %s. Each name has one kind", name, k, first[name], kind, where))
			return
		}
		kinds[name], first[name] = kind, where
	}
	set := map[string]bool{}
	for _, m := range enabled(l.c.Rows(ManglePath)) {
		for _, field := range []string{"in-zone", "out-zone"} {
			for _, it := range m.Get(field).Items() {
				if z := strings.TrimPrefix(it.Str(), "!"); !slices.Contains(EnabledZones(l.c), z) {
					l.err("E-REF", ManglePath, m.ID, field, "unknown", "there's no zone called "+z)
				}
			}
		}
		use(m.Get("new-packet-mark").Str(), "packet", "mangle "+rowName(m))
		use(m.Get("new-connection-mark").Str(), "connection", "mangle "+rowName(m))
		use(m.Get("new-routing-mark").Str(), "routing", "mangle "+rowName(m))
		if n := m.Get("new-routing-mark").Str(); n != "" {
			set[n] = true
			if !m.Get("chain").IsWord("raw-prerouting") && l.overlapsStateless(m) {
				l.warn("W-FW-16", ManglePath, m.ID, "new-routing-mark", "classifier", fmt.Sprintf("mark-routing outside raw-prerouting overlaps a stateless pair, and the classifier runs first. Some traffic may be denied as stateless-miss or untracked-drop"))
			}
		}
		l.checkAliasRef(ManglePath, m, "src-alias")
		l.checkAliasRef(ManglePath, m, "dst-alias")
		l.checkServiceRef(ManglePath, m)
		for _, n := range []string{"packet-mark", "connection-mark", "routing-mark"} {
			use(m.Get(n).Str(), strings.TrimSuffix(n, "-mark"), "mangle "+rowName(m))
		}
	}
	for _, r := range enabled(l.c.Rows(RulePath)) {
		for _, n := range []string{"packet-mark", "connection-mark", "routing-mark"} {
			use(r.Get(n).Str(), strings.TrimSuffix(n, "-mark"), "rule "+rowName(r))
		}
	}
	for _, r := range enabled(l.c.Rows(NATPath)) {
		for _, n := range []string{"packet-mark", "connection-mark", "routing-mark"} {
			use(r.Get(n).Str(), strings.TrimSuffix(n, "-mark"), "NAT rule "+rowName(r))
		}
	}
	for _, r := range enabled(l.c.Rows("/routing/rule")) {
		n := r.Get("routing-mark").Str()
		if n == "" {
			continue
		}
		use(n, "routing", "routing rule "+r.ID)
		if !set[n] {
			l.warn("W-FW-43", "/routing/rule", r.ID, "routing-mark", "never-set", fmt.Sprintf("no /firewall/mangle row sets routing mark %s, so this rule never matches", n))
		}
	}
}

func (l *lintState) overlapsStateless(m schema.Row) bool {
	for _, a := range EnabledZones(l.c) {
		for _, b := range EnabledZones(l.c) {
			if Stateless(l.c, Pair{a, b}) {
				if v := m.Get("in-interface").Str(); v != "" {
					if z, _ := ZoneOf(l.c, strings.TrimPrefix(v, "!")); z != a {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}

func (l *lintState) aliases() {
	for _, a := range l.c.Rows(AliasPath) {
		name := a.Get("name").Str()
		typ := a.Get("type").Str()
		if typ == "nested" {
			for _, m := range a.Get("members").Items() {
				if !l.aliasExists(m.Str()) {
					l.err("E-FW-38", AliasPath, a.ID, "members", "unknown", "there's no alias called "+m.Str())
				}
			}
			if cy := l.aliasCycle(name, nil); cy != nil {
				l.err("E-FW-36", AliasPath, a.ID, "members", "cycle", "a cycle in members: "+strings.Join(cy, " -> "))
			} else if d := l.aliasDepth(name, map[string]bool{}); d > 8 {
				l.err("E-FW-36", AliasPath, a.ID, "members", "depth", fmt.Sprintf("nesting is limited to 8 levels, and this has %d", d))
			}
		}
		if refs := l.referencedBy(name); len(refs) > 0 {
			switch typ {
			case "url-refresh", "geoip", "bgp-asn", "dynamic-ipv6-host":
				if l.info == nil { // At commit. The matrix has the live state, and says so per alias.
					l.warn("W-FW-31", AliasPath, a.ID, "name", "unavailable", fmt.Sprintf("alias %s has outside data that may not be available yet. Until it is, drop and reject rules using it match everything, and accept rules match nothing", name))
				}
			case "host", "network", "nested":
				if v4, v6, known := l.families(name); known && v4 == 0 && v6 == 0 && !a.Get("disabled").Bool() {
					l.warn("W-FW-28", AliasPath, a.ID, "name", "empty", fmt.Sprintf("alias %s is referenced by %s and has no entries. It may be filled at runtime. Until then its accept rules match nothing", name, strings.Join(refs, ", ")))
				}
			}
			if a.Get("disabled").Bool() {
				l.warn("W-FW-28", AliasPath, a.ID, "disabled", "disabled", fmt.Sprintf("alias %s is disabled and referenced by %s, whose rules stop matching, negated or not", name, strings.Join(refs, ", ")))
			}
		}
	}
	if l.prev != nil {
		now := map[string]bool{}
		for _, a := range l.c.Rows(AliasPath) {
			now[a.Get("name").Str()] = true
		}
		for _, a := range l.prev.Rows(AliasPath) {
			n := a.Get("name").Str()
			if !now[n] {
				for _, ref := range l.referencedBy(n) {
					l.err("E-FW-38", AliasPath, "", "name", "referenced", "alias "+n+" is gone, and "+ref+" still uses it")
				}
			}
		}
	}
	l.hostnameWithoutResolver()
	l.unresolvedSettingIdle()
	l.rejectWithIdle()
}

// isHostname says an alias entry is a name to look up: letters, and not an IPv6 address.
func isHostname(s string) bool {
	return strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") && !strings.Contains(s, ":")
}

// hostnameWithoutResolver is W-FW-18: a name to look up, when the box has no resolver path. The box's
// own lookups go to /ip/dns while it runs, and to its servers directly when it is off, so it is only
// with the service off and no servers listed that nothing can answer, unless a WAN supplies some.
func (l *lintState) hostnameWithoutResolver() {
	r, ok := l.c.Row("/ip/dns", schema.SingletonID)
	if !ok || !r.Flag("disabled", false) || len(r.Get("servers").Items()) > 0 {
		return
	}
	for _, a := range l.c.Rows(AliasPath) {
		if a.Get("type").Str() != "host" {
			continue
		}
		name := a.Get("name").Str()
		hosts := 0
		for _, it := range a.Get("entries").Items() {
			if isHostname(it.Str()) {
				hosts++
			}
		}
		for _, e := range l.aliasIndex().entries[name] {
			if isHostname(e.Get("address").Str()) {
				hosts++
			}
		}
		if hosts > 0 {
			l.warn("W-FW-18", AliasPath, a.ID, "entries", "hostname-resolver",
				"Alias "+name+" holds a hostname, and the resolver is off with no servers listed, so the name can only resolve if a WAN supplies servers. Until it resolves, rules that drop or reject on it match nothing for it, or everything with unresolved-hostname=match-everything. Turn the resolver on or list servers under /ip/dns.")
		}
	}
}

// unresolvedSettingIdle is W-FW-71: unresolved-hostname=match-everything on a rule it can't change
// (A-2100). Only a drop or reject on an alias that isn't negated has a choice to make.
func (l *lintState) unresolvedSettingIdle() {
	for _, r := range l.c.Rows(RulePath) {
		if Get(&Rule, r, "unresolved-hostname").Str() != "match-everything" {
			continue
		}
		act := Get(&Rule, r, "action").Str()
		positive := false
		for _, f := range []string{"src-alias", "dst-alias"} {
			if v := r.Get(f).Str(); v != "" && !strings.HasPrefix(v, "!") {
				positive = true
			}
		}
		if act == "accept" || !positive {
			l.warn("W-FW-71", RulePath, r.ID, "unresolved-hostname", "unresolved-hostname-idle",
				fmt.Sprintf("Rule %q sets unresolved-hostname=match-everything, which only changes a drop or reject on an alias that isn't negated. Set it back to match-nothing, or check the rule's action and aliases.", rowName(r)))
		}
	}
}

// rejectWithIdle is W-FW-74 (A-4620): reject-with set on a rule whose action is not reject, or on a pair whose
// default-action is not reject. It is stored and does nothing there. Only a value written on the row counts: the
// default is not a setting (the form shows the field only where it works, and a list leaves the cell blank).
func (l *lintState) rejectWithIdle() {
	for _, o := range []struct {
		path, field, what string
		obj               *schema.Object
	}{{RulePath, "action", "action", &Rule}, {PolicyPath, "default-action", "default-action", &Policy}} {
		for _, r := range enabled(l.c.Rows(o.path)) {
			if r.Get("reject-with").IsZero() {
				continue
			}
			if act := Get(o.obj, r, o.field).Str(); act != "reject" {
				l.warn("W-FW-74", o.path, r.ID, "reject-with", "reject-with-idle",
					fmt.Sprintf("Row %q sets reject-with, which only answers a packet the row rejects, and its %s is %s. Unset reject-with, or change the %s to reject.", rowName(r), o.what, act, o.what))
			}
		}
	}
}

func (l *lintState) aliasCycle(name string, stack []string) []string {
	if slices.Contains(stack, name) {
		return append(slices.Clone(stack), name)
	}
	r, ok := l.aliasRow(name)
	if !ok {
		return nil
	}
	stack = append(stack, name)
	for _, m := range r.Get("members").Items() {
		if cy := l.aliasCycle(m.Str(), stack); cy != nil {
			return cy
		}
	}
	return nil
}

func (l *lintState) aliasDepth(name string, seen map[string]bool) int {
	if seen[name] {
		return 0
	}
	seen[name] = true
	r, ok := l.aliasRow(name)
	if !ok {
		return 0
	}
	best := 0
	for _, m := range r.Get("members").Items() {
		if d := l.aliasDepth(m.Str(), seen); d > best {
			best = d
		}
	}
	return best + 1
}

// referencedBy lists what uses an alias.
func (l *lintState) referencedBy(name string) []string {
	return l.aliasIndex().refs[name]
}

// AliasReferrers lists what uses an alias, by kind and name: enabled rules, NAT and mangle rows,
// then nested aliases, then enabled zones, each in Rows order. For one alias; lint looks every
// alias up in one index of the config.
func AliasReferrers(c *schema.Config, name string) []string {
	return buildAliasIndex(c).refs[name]
}

// routingServices checks the services a /routing/rule names. The kernel's rule matches a protocol
// and a port range, so a service it can't say that way is refused, rather than matched more widely.
func (l *lintState) routingServices() {
	for _, r := range enabled(l.c.Rows("/routing/rule")) {
		l.checkServiceRef("/routing/rule", r)
		for _, field := range []string{"dst-service", "src-service"} {
			for _, it := range r.Get(field).Items() {
				flat, ok := FlattenService(l.c, it.Str())
				if ok && len(flat.ICMP) > 0 {
					l.err("E-RULE-SERVICE", "/routing/rule", r.ID, field, "icmp", "service "+it.Str()+" names ICMP types, and a routing rule can only match a whole protocol")
				}
			}
		}
	}
}

func (l *lintState) services() {
	l.routingServices()
	for _, s := range l.c.Rows(ServicePath) {
		name := s.Get("name").Str()
		if _, isBuiltin := BuiltinByName(name); isBuiltin {
			was := false
			if l.prev != nil {
				_, was = ServiceRow(l.prev, name)
			}
			if was {
				l.warn("W-FW-46", ServicePath, s.ID, "name", "builtin-later", "a release added a built-in called "+name+". Yours stays as it is")
			} else {
				l.err("E-FW-33", ServicePath, s.ID, "name", "builtin", name+" is a built-in, which can't be changed. Copy it to a new name")
			}
		}
		if cy, u := serviceProblem(l.c, name, nil); cy != nil {
			l.err("E-FW-32", ServicePath, s.ID, "members", "cycle", "a cycle in members: "+strings.Join(cy, " -> "))
		} else if u != "" {
			l.err("E-FW-41", ServicePath, s.ID, "members", "unknown", "there's no service called "+u)
		}
		if s.Get("owner").Str() != "" {
			l.dynamicOverlap(s)
		}
	}
}

// addonForward is W-FW-61: a port forward on an addon's dynamic service, such as a VPN provider's
// forwarded port, with nothing saying it's for the addon's tunnel. The port is opened wherever the
// row applies, so with no in-interface or in-zone it's open on every WAN as well (m9-audit,
// "Forwarded port reachable only by the tunnel").
func (l *lintState) addonForward(r schema.Row) {
	if !r.Get("in-interface").IsZero() || !r.Get("in-zone").IsZero() {
		return
	}
	for _, it := range r.Get("dst-service").Items() {
		f, ok := FlattenService(l.c, it.Str())
		if ok && strings.HasPrefix(f.Dynamic, "addon:") {
			l.warn("W-FW-61", NATPath, r.ID, "in-interface", "addon-port", fmt.Sprintf("service %s's ports are set by %s, and this forward has no in-interface or in-zone, so they're open on every interface, not only %s's tunnel. Set in-interface to the tunnel", it.Str(), f.Dynamic, strings.TrimPrefix(f.Dynamic, "addon:")))
			return
		}
	}
}

// dynamicOverlap is W-FW-20.
func (l *lintState) dynamicOverlap(s schema.Row) {
	name := s.Get("name").Str()
	for _, it := range s.Get("dst-port").Items() {
		lo, hi, _ := PortRange(it.Str())
		for _, r := range enabled(l.c.Rows(NATPath)) {
			for _, p := range r.Get("dst-port").Items() {
				if a, b, ok := PortRange(strings.TrimPrefix(p.Str(), "!")); ok && a <= hi && lo <= b {
					l.warn("W-FW-20", ServicePath, s.ID, "dst-port", "overlap", fmt.Sprintf("dynamic service %s's port %s overlaps NAT rule %s", name, it.Str(), rowName(r)))
				}
			}
		}
	}
}

// returnPath holds warnings about what the return path can't do.
func (l *lintState) returnPath() {
	pinned := l.pinnedInterfaces()
	for _, n := range pinned {
		z, ok := ZoneOf(l.c, n)
		if !ok {
			continue
		}
		for _, b := range EnabledZones(l.c) {
			if Stateless(l.c, Pair{z, b}) {
				r, _ := PolicyRow(l.c, Pair{z, b})
				l.warn("W-FW-36", PolicyPath, r.ID, "tracking", "return-path", fmt.Sprintf("traffic in stateless pair %s -> %s arrives on %s, where return-path is in effect. With no connection, replies can't be pinned, and will follow routes. Use a /routing/rule with src-address", z, b, n))
			}
		}
		for _, r := range enabled(l.c.Rows("/ip/settings/interface")) {
			if r.Get("interface").Str() == n && r.Get("rp-filter").Str() == "strict" {
				l.warn("W-FW-44", "/ip/settings/interface", r.ID, "rp-filter", "return-path", fmt.Sprintf("strict rp-filter on %s drops a connection's first packet, as the main table points at another WAN, so return-path can't work. Use loose", n))
			}
		}
	}
}

// pinnedInterfaces is the config's own idea of which interfaces are pinned, which is enough for
// a warning. The reconciler also counts what a router or a DHCP client gave it.
func (l *lintState) pinnedInterfaces() []string {
	defaults := routing.DefaultInterfaces(l.c)
	// Each family has its own return-path (A-5216): an interface is pinned when either family pins it, and
	// follows routes only when both say routes.
	mode := func(n string) string {
		words := map[string]bool{}
		for _, path := range ipfam.SettingsIfPaths {
			m := "auto"
			for _, r := range enabled(l.c.Rows(path)) {
				if r.Get("interface").Str() == n && r.Get("return-path").Str() != "" {
					m = r.Get("return-path").Str()
				}
			}
			words[m] = true
		}
		switch {
		case words["same-interface"]:
			return "same-interface"
		case words["routes"] && len(words) == 1:
			return "routes"
		}
		return "auto"
	}
	var usable, out []string
	for _, n := range defaults {
		if mode(n) != "routes" {
			usable = append(usable, n)
		}
	}
	for _, n := range usable {
		if mode(n) == "same-interface" || len(usable) > 1 {
			out = append(out, n)
		}
	}
	for _, r := range enabled(ipfam.SettingsIfRows(l.c)) {
		n := r.Get("interface").Str()
		if r.Get("return-path").Str() == "same-interface" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// tunnels is W-FW-39: a WireGuard listener no zone can reach.
func (l *lintState) tunnels() {
	for _, w := range enabled(l.c.Rows("/interface/wireguard")) {
		name := w.Get("name").Str()
		for _, z := range w.Get("allow-from").Items() {
			if !slices.Contains(EnabledZones(l.c), z.Str()) {
				l.err("E-REF", "/interface/wireguard", w.ID, "allow-from", "unknown", "there's no zone called "+z.Str())
			}
		}
		if len(w.Get("allow-from").Items()) > 0 {
			continue
		}
		if w.Get("listen-port").IsZero() && len(l.c.Rows("/interface/wireguard/peer")) == 0 {
			continue
		}
		if !l.anyAcceptToSelf(func(r schema.Row) bool {
			return slices.ContainsFunc(r.Get("dst-service").Items(), func(v schema.Value) bool { return v.Str() == "wireguard" }) || strings.Contains(r.Get("protocol").String(), "udp")
		}) {
			l.warn("W-FW-39", "/interface/wireguard", w.ID, "allow-from", "no-accept", fmt.Sprintf("%s's listen port has no accept from any zone, so nothing can reach it. Set allow-from, or add a rule", name))
		}
	}
	for _, path := range []string{"/interface/gre", "/interface/ipip", "/interface/sit", "/interface/vxlan"} {
		for _, r := range l.c.Rows(path) {
			for _, z := range r.Get("allow-from").Items() {
				if !slices.Contains(EnabledZones(l.c), z.Str()) {
					l.err("E-REF", path, r.ID, "allow-from", "unknown", "there's no zone called "+z.Str())
				}
			}
		}
	}
}

func (l *lintState) anyAcceptToSelf(f func(schema.Row) bool) bool {
	return slices.ContainsFunc(enabled(l.c.Rows(RulePath)), func(r schema.Row) bool {
		return zoneWord(l.names, r.Get("to")) == "self" && Get(&Rule, r, "action").Str() == "accept" && f(r)
	})
}

// lockout is W-FW-38, a warning that this commit may cut the session making it. Lint knows the
// session's address, and not which interface it came in on, so it warns if nothing in the config
// could let that address reach the box's management at all.
func (l *lintState) lockout(source string) {
	// A commit the HA replicator makes on the secondary has no session to lock out.
	if source == "" || source == "ha-replica" {
		return
	}
	// A zone's management with no source alias lets in anything from that zone. Lint can't know which
	// interface this session came in on, so that's enough to stay quiet: this warning only speaks when
	// it's sure.
	limited := false
	for _, z := range enabled(l.c.Rows(ZonePath)) {
		if len(ZoneManagement(z)) > 0 {
			if z.Get("management-src-alias").IsZero() {
				return
			}
			limited = true
		}
	}
	a, err := netip.ParseAddr(source)
	if err != nil {
		return
	}
	if l.anyAcceptToSelf(func(r schema.Row) bool { return addrAllows(r.Get("src-address"), a) && r.Get("src-alias").IsZero() }) {
		return
	}
	why := "no zone has management"
	if limited {
		why = "a zone's management is limited by a source alias, which may not have it"
	}
	l.warn("W-FW-38", RulePath, "", "to", "lockout", "this commit may block your current session from "+source+": "+why+", and no rule to self lets it in")
}

func addrAllows(v schema.Value, a netip.Addr) bool {
	items := v.Items()
	if len(items) == 0 {
		return true
	}
	for _, it := range items {
		neg, first, last, ok := schema.SplitAddrMatch(it.Str())
		if !ok {
			continue
		}
		in := !a.Less(first) && !last.Less(a)
		if in != neg {
			return true
		}
	}
	return false
}

func singleton(c *schema.Config, path string) schema.Row {
	if r, ok := c.Row(path, schema.SingletonID); ok {
		return r
	}
	return schema.NewRow(schema.SingletonID, "")
}

// Singleton reads a singleton's row, which may not have been written.
func Singleton(c *schema.Config, path string) schema.Row { return singleton(c, path) }

// shapedOffload is E-FW-13: a flowtable that holds a device beneath a shaped interface takes
// established flows past the shaper. Only a listed device can be wrong, as auto leaves them out.
func (l *lintState) shapedOffload() {
	set := singleton(l.c, SetPath)
	if Get(&Settings, set, "flow-offload").Str() == "no" {
		return
	}
	used := false
	for _, r := range enabled(l.c.Rows(PolicyPath)) {
		if Get(&Policy, r, "offload").Bool() {
			used = true
		}
	}
	devs := Get(&Settings, set, "flow-offload-devices")
	if !used || devs.IsWord("auto") || devs.IsZero() {
		return
	}
	listed := map[string]bool{}
	for _, it := range devs.Items() {
		listed[it.Str()] = true
	}
	uppers := qos.ShapedUppers(l.c)
	names := make([]string, 0, len(uppers))
	for up := range uppers {
		names = append(names, up)
	}
	sort.Strings(names)
	for _, up := range names {
		for _, low := range uppers[up] {
			if listed[low] {
				l.err("E-FW-13", SetPath, schema.SingletonID, "flow-offload-devices", "shaper-bypass", fmt.Sprintf("Interface %q has a shaper, but flow offload includes its lower device %q. Offloaded traffic would bypass the shaper. Remove %q from flow-offload-devices, or set offload=no on pairs using %q.", up, low, low, up))
			}
		}
	}
}

// wanToManagement is W-FW-68 (A-839): a pair from a zone with role=wan to one with role=management
// that accepts anything, by its default action or by an accept rule, a rule from or to any among
// them, and a forward's companion. An out-of-band management port is there to be reached from inside when nothing else can be,
// and a way in from the internet defeats it. One warning a row.
func (l *lintState) wanToManagement() {
	var wans, mgmts []string
	for _, z := range enabled(l.c.Rows(ZonePath)) {
		switch RoleOf(z) {
		case RoleWAN:
			wans = append(wans, z.Get("name").Str())
		case RoleManagement:
			mgmts = append(mgmts, z.Get("name").Str())
		}
	}
	if len(wans) == 0 || len(mgmts) == 0 {
		return
	}
	hits := func(ps []Pair) (Pair, bool) {
		for _, p := range ps {
			if slices.Contains(wans, p.From) && slices.Contains(mgmts, p.To) {
				return p, true
			}
		}
		return Pair{}, false
	}
	msg := func(p Pair, how string) string {
		return "zone " + p.From + " has role=wan and zone " + p.To + " role=management, and " + how + ", so the management port can be reached from the internet. Take the accept out, or set the right role on the zone"
	}
	for _, r := range enabled(l.c.Rows(PolicyPath)) {
		p := Pair{zoneWord(l.names, r.Get("from")), zoneWord(l.names, r.Get("to"))}
		if _, ok := hits([]Pair{p}); ok && Get(&Policy, r, "default-action").Str() == "accept" {
			l.warn("W-FW-68", PolicyPath, r.ID, "default-action", "wan-to-management", msg(p, "the pair's default-action is accept"))
		}
	}
	for _, r := range enabled(l.c.Rows(RulePath)) {
		if Get(&Rule, r, "action").Str() != "accept" {
			continue
		}
		if p, ok := hits(l.rowPairsMirror(r)); ok {
			l.warn("W-FW-68", RulePath, r.ID, "action", "wan-to-management", msg(p, "rule "+r.Get("name").Str()+" accepts in that pair"))
		}
	}
	// A forward's companion accepts in its pair as a rule would.
	route := ConfigRoute(l.c)
	for _, r := range enabled(l.c.Rows(NATPath)) {
		if !Get(&NAT, r, "companion-accept").Bool() {
			continue
		}
		if cp, ok := CompanionPair(l.c, r, route); ok {
			if p, ok := hits([]Pair{cp}); ok {
				l.warn("W-FW-68", NATPath, r.ID, "companion-accept", "wan-to-management", msg(p, "forward "+r.Get("name").Str()+"'s companion accepts in that pair"))
			}
		}
	}
}

// TableLinesWarn and TableLinesMax are how many lines of nft text the rules are estimated to compile
// to before W-FW-72 warns, and before E-FW-62 refuses the commit. A rule from or to any is
// written once for each pair, and a rule that logs, records or matches a port gets a chain in each, so
// 2,000 of them on 8 zones are about 450,000 lines and 100 MB of text, which nft takes minutes and
// gigabytes to check and load. Variables, for the tests.
var TableLinesWarn, TableLinesMax = 50_000, 500_000

// tableSize is W-FW-72 and E-FW-62: the rules' estimated compiled size, with the rules that cost the
// most. The estimate counts a line for each pair a rule is in, and two more for a rule that has a
// chain of its own there, which is what the measured 2,000 rules came to (about 2.8 lines a pair).
func (l *lintState) tableSize() {
	type cost struct {
		name  string
		pairs int
		lines int
	}
	var costs []cost
	total := 0
	for _, r := range enabled(l.c.Rows(RulePath)) {
		pairs := len(RowPairs(l.c, r))
		if Get(&Rule, r, "both-directions").Bool() {
			pairs *= 2
		}
		per := 1
		if Get(&Rule, r, "log").Bool() || Get(&Rule, r, "record-connections").Str() == "both" ||
			len(r.Get("dst-port").Items()) > 0 || len(r.Get("src-port").Items()) > 0 ||
			len(r.Get("dst-service").Items()) > 0 || r.Get("add-src-to-alias").Str() != "" || r.Get("add-dst-to-alias").Str() != "" {
			per += 2
		}
		costs = append(costs, cost{rowName(r), pairs, pairs * per})
		total += pairs * per
	}
	if total <= TableLinesWarn {
		return
	}
	sort.SliceStable(costs, func(i, j int) bool { return costs[i].lines > costs[j].lines })
	var top []string
	for _, c := range costs[:min(3, len(costs))] {
		top = append(top, fmt.Sprintf("%s (%d pairs)", c.name, c.pairs))
	}
	what := fmt.Sprintf("The rules compile to about %d lines of nft text, because a rule from or to any is written once for each pair of zones. The most: %s. Name the zones a rule is for, or fold rules together.", total, strings.Join(top, ", "))
	if total > TableLinesMax {
		l.err("E-FW-62", RulePath, "", "", "table-too-big", what+fmt.Sprintf(" More than %d is refused: nft would take minutes and gigabytes to check and load it.", TableLinesMax))
		return
	}
	l.warn("W-FW-72", RulePath, "", "", "table-large", what+" Past "+fmt.Sprint(TableLinesMax)+" a commit is refused.")
}

// AliasUsers answers "what uses this alias" and "which aliases hold it" for many aliases of one
// config, from one pass over it: AliasReferrers builds the whole index for each name it is asked.
type AliasUsers struct {
	idx      *aliasIndex
	memberOf map[string][]string
}

// NewAliasUsers makes the index of a config once.
func NewAliasUsers(c *schema.Config) *AliasUsers {
	u := &AliasUsers{idx: buildAliasIndex(c), memberOf: map[string][]string{}}
	for _, r := range c.Rows(AliasPath) {
		seen := map[string]bool{}
		for _, m := range r.Get("members").Items() {
			if n := m.Str(); !seen[n] {
				seen[n] = true
				u.memberOf[n] = append(u.memberOf[n], r.Get("name").Str())
			}
		}
	}
	return u
}

// Referrers is AliasReferrers for the config the index was made from.
func (u *AliasUsers) Referrers(name string) []string { return u.idx.refs[name] }

// MemberOf lists the aliases, in Rows order, that name this one as a member.
func (u *AliasUsers) MemberOf(name string) []string { return u.memberOf[name] }
