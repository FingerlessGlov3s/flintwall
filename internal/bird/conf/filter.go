package conf

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// A chain compiles to one function per family:
//
//	function fc_<chain>_<fam>(int fw_localas; int fw_ownas; bool fw_out) -> int
//
// returning 1 to accept, 2 to reject, 0 when a return row sends it back to its caller, and 3 when
// it falls off its end. jump is a call: a jumped-to chain that returns or falls off its end goes
// back to the row after the jump, and only the top chain's falling off applies its default-action
// (A-625). The caller decides what 3 means, as export treats routes network selected differently
// (A-626).
const (
	resAccept = 1
	resReject = 2
	resReturn = 0
	resEnd    = 3
)

// Well-known communities by name, RFC 1997, RFC 7611, RFC 7999, RFC 8326 and RFC 9494.
var wellKnown = map[string]string{
	"no-export": "(65535,65281)", "no-advertise": "(65535,65282)", "no-export-subconfed": "(65535,65283)",
	"no-peer": "(65535,65284)", "blackhole": "(65535,666)", "graceful-shutdown": "(65535,0)",
	"llgr-stale": "(65535,6)", "no-llgr": "(65535,7)",
}

// community writes a:b as BIRD's (a,b), with * kept.
func community(s string) string {
	if w, ok := wellKnown[s]; ok {
		return w
	}
	return "(" + strings.ReplaceAll(s, ":", ",") + ")"
}

// splitWild separates communities with a * from those without.
func splitWild(vs []string) (exact, wild []string) {
	for _, v := range vs {
		if strings.Contains(v, "*") {
			wild = append(wild, v)
		} else {
			exact = append(exact, v)
		}
	}
	return exact, wild
}

func extCommunity(s string) string { return "(" + strings.ReplaceAll(s, ":", ", ") + ")" }

func joinMap(vs []string, f func(string) string) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = f(v)
	}
	return strings.Join(out, ", ")
}

// chainName is a chain's function name. Chains are named by the operator, not by rows, so the
// name is the chain's own, lower-cased with what BIRD can't take replaced; two names that would
// collide are kept apart by a short hash.
func chainName(chain string, fam int) string {
	s := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return '_'
	}, chain)
	if strings.ToLower(chain) != s || chain != strings.ToLower(chain) {
		s += fmt.Sprintf("_%x", fnv(chain))
	}
	return fmt.Sprintf("fc_%s_%d", s, fam)
}

func fnv(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h & 0xffff
}

// ChainFunction is a chain's function name in BIRD, for status and show-compiled.
func ChainFunction(chain string, fam int) string { return chainName(chain, fam) }

// lists writes the prefix, community and AS path lists as defines.
func (g *gen) lists() {
	w := func(f string, a ...any) { fmt.Fprintf(&g.filters, f+"\n", a...) }
	for _, r := range g.e.Rows(routing.PrefixListPath) {
		var v4, v6 []string
		skippedOf := 0
		if r.Enabled() {
			for _, p := range words(r.Get("prefixes")) {
				mp, err := routing.ParseMatchPrefix(p)
				if err != nil {
					g.errorf("prefix list %s: %v", r.Get("name").Str(), err)
					continue
				}
				if mp.Is4() {
					v4 = append(v4, mp.Bird())
				} else {
					v6 = append(v6, mp.Bird())
				}
			}
			skipped, first := 0, ""
			if a := r.Get("alias").Str(); a != "" && g.in.AliasPrefixes != nil {
				for _, p := range g.in.AliasPrefixes(a) {
					pp, err := netip.ParsePrefix(p)
					if err != nil {
						continue
					}
					lengths := r.Get("alias-lengths").Str()
					if pp.Addr().Is6() {
						lengths = r.Get("alias-lengths-ipv6").Str()
					}
					s := pp.Masked().String() + lengths
					// The same rule as a prefix of the list's own (E-FILTER-PREFIX): lengths from the entry's own
					// length to the family's width. A URL alias is only seen here, after its fetch.
					if _, err := routing.ParseMatchPrefix(s); err != nil {
						// Fetched data is input, not config: an entry that doesn't fit is left out and counted, and
						// an alarm says so, where an error would stop every commit and pass on the box.
						if skipped == 0 {
							first = fmt.Sprintf("%s (%v)", p, err)
						}
						skipped++
						continue
					}
					if pp.Addr().Is4() {
						v4 = append(v4, s)
					} else {
						v6 = append(v6, s)
					}
				}
			}
			skippedOf = skipped
			if skipped > 0 {
				g.out.Skipped = append(g.out.Skipped, fmt.Sprintf("prefix list %s: %d entries of alias %s don't fit the list's alias lengths and are left out, the first is %s", r.Get("name").Str(), skipped, r.Get("alias").Str(), first))
			}
		}
		// An empty set (a disabled list, or one with nothing in this family) matches nothing. BIRD
		// has no empty prefix set literal, and the stand-in that was here ({33,33}) is refused by
		// 3.2.4, so nothing is defined and a row that names the list gets the condition false
		// (LIST-DISABLED-1; a condition is never dropped, as that widens the match).
		sort.Strings(v4)
		sort.Strings(v6)
		if g.out.Lists == nil {
			g.out.Lists = map[string]ListInfo{}
		}
		g.out.Lists[r.ID] = ListInfo{V4: len(v4), V6: len(v6), Skipped: skippedOf}
		for _, f := range []struct {
			fam int
			v   []string
		}{{4, v4}, {6, v6}} {
			if len(f.v) == 0 {
				g.emptyList(Name("pl", r.ID), f.fam)
				continue
			}
			w("define %s_%d = [ %s ];", Name("pl", r.ID), f.fam, strings.Join(f.v, ", "))
		}
	}
	for _, r := range g.e.Rows(routing.CommunityListPath) {
		var std, large, ext []string
		if r.Enabled() {
			if c := words(r.Get("communities")); len(c) > 0 {
				std = strings.Split(joinMap(c, community), ", ")
			}
			if c := words(r.Get("large-communities")); len(c) > 0 {
				large = strings.Split(joinMap(c, community), ", ")
			}
			if c := words(r.Get("ext-communities")); len(c) > 0 {
				ext = nil
				for _, x := range c {
					ext = append(ext, extCommunity(x))
				}
			}
		}
		// A kind with no members (all of them, for a disabled list) is not defined: it matches
		// nothing (LIST-DISABLED-1).
		for _, k := range []struct {
			suffix, kind string
			v            []string
		}{{"", "s", std}, {"_l", "l", large}, {"_e", "e", ext}} {
			if len(k.v) == 0 {
				g.emptyList(Name("cl", r.ID), k.kind)
				continue
			}
			w("define %s = [ %s ];", Name("cl", r.ID)+k.suffix, strings.Join(k.v, ", "))
		}
	}
	if len(g.e.Rows(routing.PrefixListPath))+len(g.e.Rows(routing.CommunityListPath)) > 0 {
		w("")
	}
}

// emptyList records that a list has no members of a kind, so nothing is defined for it.
func (g *gen) emptyList(name string, kind any) {
	if g.empty == nil {
		g.empty = map[string]bool{}
	}
	g.empty[fmt.Sprint(name, "/", kind)] = true
}

func (g *gen) isEmptyList(name string, kind any) bool { return g.empty[fmt.Sprint(name, "/", kind)] }

func (g *gen) listID(path, name string) (string, bool) {
	for _, r := range g.e.Rows(path) {
		if r.Get("name").Str() == name {
			return r.ID, true
		}
	}
	g.errorf("no %s named %s", path, name)
	return "", false
}

// chainRows is a chain's enabled rows, in order.
func (g *gen) chainRows(chain string) []schema.EffRow {
	var out []schema.EffRow
	for _, r := range g.e.Rows(routing.FilterPath) {
		if r.Get("chain").Str() == chain && r.Enabled() {
			out = append(out, r)
		}
	}
	return out
}

// ChainDefault is a chain's default-action: the one its rows set, or reject.
func ChainDefault(e *schema.Effective, chain string) string {
	for _, r := range e.Rows(routing.FilterPath) {
		if r.Get("chain").Str() == chain && !r.Get("default-action").IsZero() {
			if v, src := r.Lookup("default-action"); src != schema.FromDefault {
				return v.Str()
			}
		}
	}
	return "reject"
}

// chain emits a chain's function for a family, and the chains it jumps to, once each.
func (g *gen) chain(chain string, fam int) string {
	name := chainName(chain, fam)
	if g.chains[name] {
		return name
	}
	g.chains[name] = true
	var body strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&body, f+"\n", a...) }
	for _, r := range g.chainRows(chain) {
		if r.Get("action").Str() == "raw" {
			w("\t# raw BIRD text, row %s", strings.ToLower(r.ID))
			raw := r.Get("raw").Str()
			if HasPlaceholder(raw) {
				g.errorf("raw row %s holds {{, which is a placeholder the subsystem fills in: raw text can't carry one", strings.ToLower(r.ID))
				raw = strings.ReplaceAll(raw, "{{", "")
			}
			for _, l := range strings.Split(strings.TrimSpace(raw), "\n") {
				w("\t%s", l)
			}
			continue
		}
		conds, ok := g.conditions(r, fam)
		if !ok {
			if !r.Get("match-invert").Bool() {
				continue // the row can't match here
			}
			// An inverted row matches exactly when its matches don't, and in the other family they never
			// do: it fires for every route, as the list case does with its false.
			conds = []string{"false"}
		}
		sets := g.settings(r, fam)
		act := ""
		switch r.Get("action").Str() {
		case "accept":
			act = fmt.Sprintf("return %d;", resAccept)
		case "reject":
			act = fmt.Sprintf("return %d;", resReject)
		case "return":
			act = fmt.Sprintf("return %d;", resReturn)
		case "jump":
			target := r.Get("jump-target").Str()
			fn := g.chain(target, fam)
			act = fmt.Sprintf("case %s(fw_localas, fw_ownas, fw_out) { %d: return %d; %d: return %d; }", fn, resAccept, resAccept, resReject, resReject)
		}
		cond := "true"
		if len(conds) > 0 {
			cond = strings.Join(conds, " && ")
		}
		if r.Get("match-invert").Bool() {
			cond = "!(" + cond + ")"
		}
		w("\t# row %s", strings.ToLower(r.ID))
		w("\tif %s then {", cond)
		for _, s := range sets {
			w("\t\t%s", s)
		}
		if act != "" {
			w("\t\t%s", act)
		}
		w("\t}")
	}
	w("\treturn %d;", resEnd)
	fmt.Fprintf(&g.filters, "function %s(int fw_localas; int fw_ownas; bool fw_out) -> int {\n%s}\n\n", name, body.String())
	return name
}

func rangeTest(attr, v string) string {
	lo, hi, found := strings.Cut(v, "-")
	if !found {
		return attr + " = " + lo
	}
	return fmt.Sprintf("(%s >= %s && %s <= %s)", attr, lo, attr, hi)
}

func or(parts []string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, " || ") + ")"
}

var protoSource = map[string]string{"bgp": "RTS_BGP", "ospf": "RTS_OSPF", "ospf-ia": "RTS_OSPF_IA", "ospf-ext1": "RTS_OSPF_EXT1",
	"ospf-ext2": "RTS_OSPF_EXT2", "static": "RTS_STATIC", "connected": "RTS_DEVICE"}

// KernelOrigin is each kernel writer's protocol number, by match-kernel-origin's and redistribute's names.
var KernelOrigin = map[string]int{"static": ProtoStatic, "ppp": ProtoPPP, "dhcp": ProtoDHCP, "slaac": ProtoRA, "addon": ProtoAddon}

var routeDest = map[string]string{"unicast": "RTD_UNICAST", "blackhole": "RTD_BLACKHOLE", "unreachable": "RTD_UNREACHABLE", "prohibit": "RTD_PROHIBIT"}

// conditions are a row's matches for one family. ok is false when the row can't match there.
func (g *gen) conditions(r schema.EffRow, fam int) ([]string, bool) {
	var out []string
	// Prefixes: only this family's. A row whose prefixes are all the other family's is dropped.
	if ps := words(r.Get("match-prefix")); len(ps) > 0 {
		var mine []string
		for _, p := range ps {
			mp, err := routing.ParseMatchPrefix(p)
			if err != nil {
				g.errorf("chain %s: %v", r.Get("chain").Str(), err)
				continue
			}
			if mp.Is4() == (fam == 4) {
				mine = append(mine, mp.Bird())
			}
		}
		if len(mine) == 0 {
			return nil, false
		}
		out = append(out, "net ~ [ "+strings.Join(mine, ", ")+" ]")
	}
	if ls := words(r.Get("match-prefix-list")); len(ls) > 0 {
		var parts []string
		for _, l := range ls {
			if id, ok := g.listID(routing.PrefixListPath, l); ok {
				if g.isEmptyList(Name("pl", id), fam) {
					continue
				}
				parts = append(parts, fmt.Sprintf("net ~ %s_%d", Name("pl", id), fam))
			}
		}
		// Every list named is empty or unknown: the row matches nothing, it does not lose the condition.
		if len(parts) == 0 {
			parts = []string{"false"}
		}
		out = append(out, or(parts))
	}
	if v := r.Get("match-prefix-length").Str(); v != "" {
		out = append(out, rangeTest("net.len", v))
	}
	var paths []string
	if v := r.Get("match-as-path").Str(); v != "" {
		t, err := routing.ASPathTest(v)
		if err != nil {
			g.errorf("chain %s: %v", r.Get("chain").Str(), err)
		} else {
			paths = append(paths, t)
		}
	}
	if v := r.Get("match-as-path-mask").Str(); v != "" {
		if m, err := routing.ASPathMask(v); err == nil {
			paths = append(paths, "bgp_path ~ "+m)
		} else {
			g.errorf("chain %s: %v", r.Get("chain").Str(), err)
		}
	}
	if len(paths) > 0 {
		out = append(out, paths...)
	}
	if ls := words(r.Get("match-as-path-list")); len(ls) > 0 {
		var parts []string
		for _, l := range ls {
			for _, lr := range g.e.Rows(routing.ASPathListPath) {
				if lr.Get("name").Str() != l || !lr.Enabled() {
					continue
				}
				for _, p := range words(lr.Get("patterns")) {
					if t, err := routing.ASPathTest(p); err == nil {
						parts = append(parts, t)
					}
				}
			}
		}
		if len(parts) == 0 {
			parts = []string{"false"}
		}
		out = append(out, or(parts))
	}
	if v := r.Get("match-as-path-length").Str(); v != "" {
		out = append(out, rangeTest("bgp_path.len", v))
	}
	if v := words(r.Get("match-first-as")); len(v) > 0 {
		out = append(out, "bgp_path.first ~ [ "+strings.Join(v, ", ")+" ]")
	}
	if v := words(r.Get("match-origin-as")); len(v) > 0 {
		out = append(out, "bgp_path.last ~ [ "+strings.Join(v, ", ")+" ]")
	}
	mode := r.Get("match-community-mode").Str()
	for _, c := range []struct {
		field, attr string
		conv        func(string) string
	}{{"match-community", "bgp_community", community}, {"match-large-community", "bgp_large_community", community}, {"match-ext-community", "bgp_ext_community", extCommunity}} {
		vs := words(r.Get(c.field))
		if len(vs) == 0 {
			continue
		}
		switch mode {
		case "all":
			for _, v := range vs {
				out = append(out, c.conv(v)+" ~ "+c.attr)
			}
		case "exact":
			for _, v := range vs {
				if strings.Contains(v, "*") {
					g.errorf("chain %s: match-community-mode=exact can't take a wildcard, %s", r.Get("chain").Str(), v)
				}
			}
			// Exactly these: each is there, and nothing else is.
			for _, v := range vs {
				out = append(out, c.conv(v)+" ~ "+c.attr)
			}
			out = append(out, fmt.Sprintf("%s.len = %d", c.attr, len(vs)))
		default:
			// Exact ones as terms, as a set takes only number keys (round 3: an IPv4-keyed extended
			// community in a set is "Expression of type int expected"); wildcards as a set.
			exact, wild := splitWild(vs)
			var any []string
			for _, v := range exact {
				any = append(any, c.conv(v)+" ~ "+c.attr)
			}
			if len(wild) > 0 {
				any = append(any, c.attr+" ~ [ "+joinMap(wild, c.conv)+" ]")
			}
			out = append(out, or(any))
		}
	}
	if ls := words(r.Get("match-community-list")); len(ls) > 0 {
		if mode != "any" && mode != "" {
			g.errorf("chain %s: a community list matches any of its members, and match-community-mode is %s", r.Get("chain").Str(), mode)
		}
		var parts []string
		for _, l := range ls {
			if id, ok := g.listID(routing.CommunityListPath, l); ok {
				n := Name("cl", id)
				for _, k := range [][3]string{{"s", "", "bgp_community"}, {"l", "_l", "bgp_large_community"}, {"e", "_e", "bgp_ext_community"}} {
					if !g.isEmptyList(n, k[0]) {
						parts = append(parts, fmt.Sprintf("%s ~ %s%s", k[2], n, k[1]))
					}
				}
			}
		}
		if len(parts) == 0 {
			parts = []string{"false"}
		}
		out = append(out, "("+strings.Join(parts, " || ")+")")
	}
	for _, f := range [][2]string{{"match-next-hop", "bgp_next_hop"}, {"match-gateway", "gw"}} {
		var parts []string
		for _, v := range words(r.Get(f[0])) {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, err2 := netip.ParseAddr(v)
				if err2 != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if p.Addr().Is4() == (fam == 4) || f[0] == "match-next-hop" {
				parts = append(parts, f[1]+" ~ "+p.Masked().String())
			}
		}
		if len(parts) > 0 {
			out = append(out, or(parts))
		} else if len(words(r.Get(f[0]))) > 0 {
			return nil, false
		}
	}
	if v := r.Get("match-origin").Str(); v != "" {
		out = append(out, "bgp_origin = ORIGIN_"+strings.ToUpper(v))
	}
	if v := r.Get("match-local-pref").Str(); v != "" {
		out = append(out, rangeTest("bgp_local_pref", v))
	}
	if v := r.Get("match-med").Str(); v != "" {
		out = append(out, rangeTest("bgp_med", v))
	}
	if vs := words(r.Get("match-protocol")); len(vs) > 0 {
		out = append(out, "source ~ [ "+joinMap(vs, func(s string) string { return protoSource[s] })+" ]")
	}
	if vs := words(r.Get("match-kernel-origin")); len(vs) > 0 {
		out = append(out, "source = RTS_INHERIT && krt_source ~ [ "+joinMap(vs, func(s string) string { return strconv.Itoa(KernelOrigin[s]) })+" ]")
	}
	if v := r.Get("match-route-type").Str(); v != "" {
		out = append(out, "dest = "+routeDest[v])
	}
	if vs := words(r.Get("match-interface")); len(vs) > 0 {
		out = append(out, or(mapStrings(vs, func(s string) string { return "ifname = " + g.quote(s) })))
	}
	if vs := words(r.Get("match-peer")); len(vs) > 0 {
		var parts []string
		for _, p := range vs {
			for _, pr := range g.e.Rows(routing.BGPPeerPath) {
				if pr.Get("name").Str() == p {
					parts = append(parts, "proto = "+g.quote(Name("bgp", pr.ID)))
				}
			}
		}
		if len(parts) == 0 {
			parts = []string{"false"}
		}
		out = append(out, or(parts))
	}
	if v := r.Get("match-ospf-metric").Str(); v != "" {
		out = append(out, "("+rangeTest("ospf_metric1", v)+" || "+rangeTest("ospf_metric2", v)+")")
	}
	if v := r.Get("match-ospf-tag"); !v.IsZero() {
		out = append(out, "ospf_tag = "+v.String())
	}
	if v := r.Get("match-rpki").Str(); v != "" {
		// The origin of a path with no ordinary AS (an iBGP route, a confederation member's, the box's own routes
		// on export) is the AS's own, fw_ownas, as the peer's rov line has it: BIRD reads the last AS of such a
		// path as 0 or a sub-AS. OSPF passes 0, having no AS.
		up := strings.ToUpper(v)
		out = append(out, fmt.Sprintf("((bgp_path.len = 0 && roa_check(fw_roa%d, net, fw_ownas) = ROA_%s) || (bgp_path.len > 0 && roa_check(fw_roa%d, net, bgp_path.last) = ROA_%s))", fam, up, fam, up))
	}
	if v := r.Get("match-tag"); !v.IsZero() {
		out = append(out, "fw_tag = "+v.String())
	}
	return out, true
}

func mapStrings(vs []string, f func(string) string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = f(v)
	}
	return out
}

var krtNames = []struct{ field, attr string }{
	{"set-mtu", "krt_mtu"}, {"set-advmss", "krt_advmss"}, {"set-window", "krt_window"}, {"set-ssthresh", "krt_ssthresh"},
	{"set-cwnd", "krt_cwnd"}, {"set-reordering", "krt_reordering"}, {"set-hoplimit", "krt_hoplimit"},
	{"set-initcwnd", "krt_initcwnd"}, {"set-initrwnd", "krt_initrwnd"}, {"set-realm", "krt_realm"},
}

// settings are a row's set-* statements for one family.
func (g *gen) settings(r schema.EffRow, fam int) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if v := r.Get("set-local-pref"); !v.IsZero() {
		add("bgp_local_pref = %s;", v)
	}
	if v := r.Get("set-med"); !v.IsZero() {
		add("bgp_med = %s;", v)
	}
	for _, as := range words(r.Get("set-path-delete")) {
		add("bgp_path.delete(%s);", as)
	}
	for _, as := range words(r.Get("set-prepend-as")) {
		add("bgp_path.prepend(%s);", as)
	}
	if v := r.Get("set-prepend"); !v.IsZero() {
		for i := int64(0); i < v.Int(); i++ {
			add("bgp_path.prepend(fw_localas);")
		}
	}
	type comm struct{ set, add, rm, attr, clear string }
	for _, c := range []comm{
		{"set-community", "add-community", "remove-community", "bgp_community", "-empty-"},
		{"set-large-community", "add-large-community", "remove-large-community", "bgp_large_community", "---empty---"},
		{"set-ext-community", "add-ext-community", "remove-ext-community", "bgp_ext_community", "--empty--"},
	} {
		conv := community
		if c.attr == "bgp_ext_community" {
			conv = extCommunity
		}
		if _, src := r.Lookup(c.set); src != schema.FromDefault {
			// The empty literals of filter/config.Y: -empty- for a clist, --empty-- for an eclist,
			// ---empty--- for an lclist. An eclist set can't wildcard the key, so delete couldn't clear it.
			add("%s = %s;", c.attr, c.clear)
			for _, v := range words(r.Get(c.set)) {
				add("%s.add(%s);", c.attr, conv(v))
			}
		}
		if vs := words(r.Get(c.rm)); len(vs) > 0 {
			exact, wild := splitWild(vs)
			for _, v := range exact {
				add("%s.delete(%s);", c.attr, conv(v))
			}
			if len(wild) > 0 {
				add("%s.delete([ %s ]);", c.attr, joinMap(wild, conv))
			}
		}
		for _, v := range words(r.Get(c.add)) {
			add("%s.add(%s);", c.attr, conv(v))
		}
	}
	for _, l := range words(r.Get("remove-community-list")) {
		if id, ok := g.listID(routing.CommunityListPath, l); ok {
			n := Name("cl", id)
			for _, k := range [][3]string{{"s", "", "bgp_community"}, {"l", "_l", "bgp_large_community"}, {"e", "_e", "bgp_ext_community"}} {
				if !g.isEmptyList(n, k[0]) {
					add("%s.delete(%s%s);", k[2], n, k[1])
				}
			}
		}
	}
	if v := r.Get("set-next-hop").Str(); v != "" && famOf(v) == fam {
		add("if fw_out then bgp_next_hop = %s; else gw = %s;", v, v)
	}
	if v := r.Get("set-pref-src").Str(); v != "" && famOf(v) == fam {
		add("krt_prefsrc = %s;", v)
	}
	if v := r.Get("set-distance"); !v.IsZero() {
		n := v.Int()
		add("preference = %d;", 1024-2*n)
		add("if source = RTS_BGP then krt_metric = %d; else krt_metric = %d;", n*1000+RankBGP, n*1000+RankOSPF)
	}
	if v := r.Get("set-origin").Str(); v != "" {
		add("bgp_origin = ORIGIN_%s;", strings.ToUpper(v))
	}
	if v := r.Get("set-weight"); !v.IsZero() {
		add("weight = %s;", v)
	}
	if v := r.Get("set-route-type").Str(); v != "" {
		add("dest = %s;", routeDest[v])
	}
	if v := r.Get("set-tag"); !v.IsZero() {
		add("fw_tag = %s;", v)
	}
	for _, f := range [][2]string{{"set-ospf-metric1", "ospf_metric1"}, {"set-ospf-metric2", "ospf_metric2"}, {"set-ospf-tag", "ospf_tag"}} {
		if v := r.Get(f[0]); !v.IsZero() {
			add("%s = %s;", f[1], v)
		}
	}
	for _, k := range krtNames {
		if v := r.Get(k.field); !v.IsZero() {
			add("%s = %s;", k.attr, v)
		}
	}
	// The kernel keeps rtt in eighths of a millisecond and rttvar in quarters, and BIRD passes the number on as it is
	// (read from the kernel's route: 100 ms written as 100 came back as 12 ms); rto_min is in milliseconds.
	for _, f := range []struct {
		field, attr string
		per         int64
	}{{"set-rtt", "krt_rtt", 8}, {"set-rttvar", "krt_rttvar", 4}, {"set-rto-min", "krt_rto_min", 1}} {
		if v := r.Get(f.field); !v.IsZero() {
			add("%s = %d;", f.attr, dur(v).Milliseconds()*f.per)
		}
	}
	// krt_feature_ecn is a bit, true or false (sysdep/linux/netlink.Y's attr_bit); the others are ints.
	if v, src := r.Lookup("set-ecn"); src != schema.FromDefault && !v.IsZero() {
		add("krt_feature_ecn = %v;", v.Bool())
	}
	for _, f := range [][2]string{{"set-quickack", "krt_quickack"}, {"set-fastopen-no-cookie", "krt_fastopen_no_cookie"}} {
		if v, src := r.Lookup(f[0]); src != schema.FromDefault && !v.IsZero() {
			add("%s = %d;", f[1], b2i(v.Bool()))
		}
	}
	if v := r.Get("set-congctl").Str(); v != "" {
		add("krt_congctl = %s;", g.quote(v))
	}
	if v := r.Get("set-kernel-scope").Str(); v != "" {
		// krt_scope is T_INT in netlink.c: the kernel's numbers.
		add("krt_scope = %d;", map[string]int{"global": 0, "site": 200, "link": 253, "host": 254}[v])
	}
	for _, m := range words(r.Get("set-lock")) {
		add("krt_lock_%s = true;", strings.ReplaceAll(m, "-", "_"))
	}
	return out
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
