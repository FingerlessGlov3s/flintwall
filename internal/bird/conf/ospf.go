package conf

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

func (g *gen) ospf() {
	for _, in := range g.rows(routing.OSPFInstancePath) {
		g.ospfInstance(in)
	}
}

func (g *gen) ospfInstance(in schema.EffRow) {
	name := Name("ospf", in.ID)
	g.out.Names[name] = Origin{Path: routing.OSPFInstancePath, ID: in.ID, Name: in.Get("name").Str()}
	fam := 4
	if routing.OSPFFamily(rowOf(g.e, in)) == "ipv6" {
		fam = 6
	}
	var b strings.Builder
	w := func(depth int, f string, a ...any) {
		fmt.Fprintf(&b, strings.Repeat("\t", depth)+f+"\n", a...)
	}
	fmt.Fprintf(&b, "protocol ospf v%s %s {\n", in.Get("version").Str(), name)
	w(1, "description %s;", g.quote(in.Get("name").Str()))
	w(1, "vrf default;")
	if rid := in.Get("router-id").Str(); rid != "" && rid != "auto" {
		w(1, "router id %s;", rid)
	}
	w(1, "rfc1583compat %s;", yesno(in.Get("rfc1583-compat").Bool()))
	if in.Get("version").Str() == "3" {
		w(1, "rfc5838 %s;", yesno(in.Get("rfc5838").Bool()))
	}
	if id := in.Get("instance-id").Int(); id != 0 {
		w(1, "instance id %d;", id)
	}
	stub := in.Get("stub-router").Bool() || g.in.GracefulShutdown || g.in.Standby
	w(1, "stub router %s;", yesno(stub))
	w(1, "tick %d;", in.Get("tick").Int())
	if in.Get("ecmp").Bool() {
		w(1, "ecmp yes limit %d;", in.Get("ecmp-limit").Int())
	} else {
		w(1, "ecmp no;")
	}
	w(1, "merge external %s;", yesno(in.Get("merge-external").Bool()))
	switch in.Get("graceful-restart").Str() {
	case "yes":
		w(1, "graceful restart yes;")
	case "no":
		w(1, "graceful restart no;")
	default:
		w(1, "graceful restart aware;")
	}
	w(1, "graceful restart time %d;", in.Get("graceful-restart-time").Int())
	if d := words(in.Get("debug")); len(d) > 0 {
		w(1, "debug { %s };", strings.Join(d, ", "))
	} else {
		w(1, "debug { states };")
	}
	inF, outF := name+"_in", name+"_out"
	g.ospfFilters(in, fam, inF, outF)
	w(1, "ipv%d {", fam)
	w(2, "table %s;", g.table(in.Get("routing-table").Str(), fam))
	w(2, "import filter %s;", inF)
	if g.ospfExports(in) {
		w(2, "export filter %s;", outF)
	} else {
		// BIRD takes an instance with any export filter but "none" for an ASBR and refuses a stub area on it
		// ("ASBR must be in non-stub area"): an instance that exports nothing says so.
		w(2, "export none;")
	}
	w(1, "};")
	areas := map[string]schema.EffRow{}
	for _, a := range g.rows(routing.OSPFAreaPath) {
		if a.Get("instance").Str() == in.ID {
			areas[a.ID] = a
		}
	}
	for _, a := range g.rows(routing.OSPFAreaPath) {
		if _, ok := areas[a.ID]; !ok {
			continue
		}
		g.ospfArea(&b, in, a, areas)
	}
	b.WriteString("}\n\n")
	g.protos.WriteString(b.String())
	g.out.Sessions[name] = b.String()
}

func (g *gen) ospfArea(b *strings.Builder, in, a schema.EffRow, areas map[string]schema.EffRow) {
	w := func(depth int, f string, args ...any) {
		fmt.Fprintf(b, strings.Repeat("\t", depth)+f+"\n", args...)
	}
	w(1, "area %s {", areaID(a.Get("area-id").Str()))
	switch a.Get("type").Str() {
	case "stub":
		w(2, "stub yes;")
	case "nssa":
		w(2, "nssa;") // bare NSSA in 3.4.0's proto/ospf/config.Y
	}
	if t := a.Get("type").Str(); t != "default" {
		// BIRD's own default is summary no, the reverse of what the name suggests, so always say.
		w(2, "summary %s;", yesno(!a.Get("no-summaries").Bool()))
		w(2, "default cost %d;", a.Get("default-cost").Int())
	}
	if a.Get("type").Str() == "nssa" {
		// default nssa needs summary propagation, and default cost2 needs default nssa, or BIRD refuses
		// the config (proto/ospf/config.Y), so both are written only when on.
		if a.Get("default-nssa").Bool() {
			w(2, "default nssa yes;")
			if v := a.Get("default-cost2"); !v.IsZero() {
				w(2, "default cost2 %d;", v.Int())
			}
		}
		w(2, "translator %s;", yesno(a.Get("nssa-translator").Str() == "yes"))
		w(2, "translator stability %d;", a.Get("nssa-translator-stability").Int())
	}
	if rs := words(a.Get("ranges")); len(rs) > 0 {
		w(2, "networks {")
		for _, r := range rs {
			w(3, "%s;", r)
		}
		w(2, "};")
	}
	if rs := words(a.Get("external-ranges")); len(rs) > 0 {
		w(2, "external {")
		for _, r := range rs {
			w(3, "%s;", r)
		}
		w(2, "};")
	}
	for _, s := range words(a.Get("stubnets")) {
		f := strings.Fields(s)
		var opts []string
		for i := 1; i < len(f); i++ {
			if f[i] == "cost" && i+1 < len(f) {
				opts = append(opts, "cost "+f[i+1]+";")
				i++
			} else {
				opts = append(opts, f[i]+";")
			}
		}
		w(2, "stubnet %s { %s };", f[0], strings.Join(opts, " "))
	}
	for _, ir := range g.rows(routing.OSPFInterfacePath) {
		if ir.Get("area").Str() != a.ID && ir.Get("vlink-transit-area").Str() != a.ID {
			continue
		}
		vlink := !ir.Get("vlink-neighbor-id").IsZero()
		// A virtual link is written in the area it crosses, as BIRD has it.
		if vlink && ir.Get("vlink-transit-area").Str() != a.ID || !vlink && ir.Get("area").Str() != a.ID {
			continue
		}
		g.ospfInterface(b, in, ir, vlink)
	}
	w(1, "};")
}

// ifacePatterns writes BIRD's interface list. BIRD takes the first node that matches an interface
// and stops, so a leading - only leaves an interface out when it comes before the pattern that would
// take it: the exclusions go first, whatever order they were written in. A prefix in a node binds to
// that node's pattern alone and a node with no pattern takes every interface, so each pattern gets
// its own node for each network and a network never stands alone.
func (g *gen) ifacePatterns(pats, nets []string) string {
	var out []string
	for _, p := range pats {
		if strings.HasPrefix(p, "-") {
			out = append(out, g.quote(p))
		}
	}
	for _, p := range pats {
		if strings.HasPrefix(p, "-") {
			continue
		}
		if len(nets) == 0 {
			out = append(out, g.quote(p))
		}
		for _, n := range nets {
			out = append(out, g.quote(p)+" "+n)
		}
	}
	return strings.Join(out, ", ")
}

// areaID writes an area id in the dotted form, which BIRD takes whatever the operator wrote.
func areaID(s string) string {
	n := routing.AreaKey(s)
	return fmt.Sprintf("%d.%d.%d.%d", n>>24, n>>16&0xff, n>>8&0xff, n&0xff)
}

func (g *gen) ospfInterface(b *strings.Builder, in, ir schema.EffRow, vlink bool) {
	w := func(depth int, f string, a ...any) {
		fmt.Fprintf(b, strings.Repeat("\t", depth)+f+"\n", a...)
	}
	head := ""
	if vlink {
		head = "virtual link " + ir.Get("vlink-neighbor-id").Str()
	} else {
		head = "interface " + g.ifacePatterns(words(ir.Get("interfaces")), words(ir.Get("networks")))
	}
	if v := ir.Get("instance-id"); !v.IsZero() {
		head += fmt.Sprintf(" instance %d", v.Int())
	}
	w(2, "%s {", head)
	ty := map[string]string{"broadcast": "broadcast", "nbma": "nonbroadcast", "ptp": "pointopoint", "ptmp": "pointomultipoint"}
	if t, ok := ty[ir.Get("type").Str()]; ok && !vlink {
		w(3, "type %s;", t)
	}
	// A virtual link takes only hello, retransmit, transmit delay, wait, dead and authentication
	// (ospf_vlink_item in 3.4.0's proto/ospf/config.Y).
	if !vlink {
		cost := ir.Get("cost").Int()
		if g.in.Standby {
			// A stub router's transit links already cost the most, but its stub links, such as a
			// passive LAN both boxes are on, keep their cost (RFC 6987), so neighbours would share
			// that LAN's traffic with the standby, whose gate drops it. The standby's cost is the
			// most an interface can have, so the active wins on every link (open-questions M12-3).
			cost = MaxOSPFCost
		}
		w(3, "cost %d;", cost)
		w(3, "priority %d;", ir.Get("priority").Int())
	}
	w(3, "hello %d;", ir.Get("hello-interval").Int())
	w(3, "dead %d;", ir.Get("dead-interval").Int())
	w(3, "retransmit %d;", ir.Get("retransmit-interval").Int())
	w(3, "transmit delay %d;", ir.Get("transmit-delay").Int())
	if v := ir.Get("wait-interval"); !v.IsZero() {
		w(3, "wait %d;", v.Int())
	}
	if !vlink {
		w(3, "poll %d;", ir.Get("poll-interval").Int())
	}
	passive := ir.Get("passive").Str() == "yes" || ir.Get("passive").Str() == "auto" && in.Get("passive-default").Bool()
	if !vlink {
		w(3, "stub %s;", yesno(passive))
	}
	if auth := ir.Get("auth").Str(); auth != "none" {
		if auth == "simple" {
			w(3, "authentication simple;")
		} else {
			w(3, "authentication cryptographic;")
		}
		w(3, "password %s {", g.secret(ir.Get("auth-key")))
		w(4, "id %d;", ir.Get("auth-id").Int())
		if auth != "simple" {
			w(4, "algorithm %s;", strings.ReplaceAll(auth, "-", " "))
		}
		w(3, "};")
		for _, k := range g.rows(routing.OSPFAuthKeyPath) {
			if k.Get("interface").Str() != ir.ID {
				continue
			}
			w(3, "password %s {", g.secret(k.Get("key")))
			w(4, "id %d;", k.Get("key-id").Int())
			alg := k.Get("algorithm").Str()
			if alg == "" {
				alg = auth
			}
			if alg != "simple" {
				w(4, "algorithm %s;", strings.ReplaceAll(alg, "-", " "))
			}
			for _, f := range [][2]string{{"generate-from", "generate from"}, {"generate-to", "generate to"}, {"accept-from", "accept from"}, {"accept-to", "accept to"}} {
				if v := k.Get(f[0]).Str(); v != "" {
					w(4, "%s %s;", f[1], g.quote(v))
				}
			}
			w(3, "};")
		}
	}
	if !vlink {
		w(3, "bfd %s;", yesno(ir.Get("use-bfd").Bool()))
		w(3, "ecmp weight %d;", ir.Get("ecmp-weight").Int())
		w(3, "check link %s;", yesno(ir.Get("check-link").Bool()))
		switch ir.Get("ttl-security").Str() {
		case "yes":
			w(3, "ttl security yes;")
		case "tx-only":
			w(3, "ttl security tx only;")
		}
		switch v := txt(ir.Get("rx-buffer")); v {
		case "normal", "large":
			w(3, "rx buffer %s;", v)
		case "auto", "":
		default:
			w(3, "rx buffer %s;", v)
		}
		if v := ir.Get("tx-length"); !v.IsZero() {
			w(3, "tx length %d;", v.Int())
		}
		// Version-bound options, as proto/ospf/config.Y checks them: link lsa suppression is OSPFv3's,
		// real broadcast, ptp netmask and ptp address OSPFv2's.
		v3 := in.Get("version").Str() == "3"
		if v3 {
			w(3, "link lsa suppression %s;", yesno(ir.Get("link-lsa-suppression").Bool()))
		}
		w(3, "strict nonbroadcast %s;", yesno(ir.Get("strict-nonbroadcast").Bool()))
		if !v3 {
			w(3, "real broadcast %s;", yesno(ir.Get("real-broadcast").Bool()))
		}
		for _, f := range [][2]string{{"ptp-netmask", "ptp netmask"}, {"ptp-address", "ptp address"}} {
			if v3 {
				break
			}
			switch ir.Get(f[0]).Str() {
			case "yes", "no":
				w(3, "%s %s;", f[1], ir.Get(f[0]).Str())
			}
		}
		if v := ir.Get("tx-class"); !v.IsZero() {
			w(3, "tx class %d;", v.Int())
		}
		if ns := words(ir.Get("neighbors")); len(ns) > 0 {
			w(3, "neighbors {")
			for _, n := range ns {
				w(4, "%s;", n)
			}
			w(3, "};")
		}
	}
	w(2, "};")
}

// ospfExports says an OSPF instance exports anything: it redistributes, originates a default, or has an out-filter.
func (g *gen) ospfExports(in schema.EffRow) bool {
	return len(words(in.Get("redistribute"))) > 0 || in.Get("originate-default").Str() == "if-installed" ||
		in.Get("originate-default").Str() == "always" || in.Get("out-filter").Str() != ""
}

// ospfFilters writes an instance's import and export filters.
func (g *gen) ospfFilters(in schema.EffRow, fam int, inF, outF string) {
	// Each pair of filters is built in a buffer of its own and appended whole: g.chain writes the
	// chain's function into g.filters, and doing that between the opening of a filter and its end
	// put the function inside the filter (BIRD: "unexpected FUNCTION"). The chains go first.
	var buf strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&buf, f+"\n", a...) }
	d := in.Get("distance").Int()
	inFn, outFn := "", ""
	if c := in.Get("in-filter").Str(); c != "" {
		inFn = g.chain(c, fam)
	}
	if c := in.Get("out-filter").Str(); c != "" {
		outFn = g.chain(c, fam)
	}
	w("filter %s {", inF)
	w("\tpreference = %d;", 1024-2*d)
	w("\tkrt_metric = %d;", d*1000+RankOSPF)
	if c := in.Get("in-filter").Str(); c != "" {
		fn := inFn
		if ChainDefault(g.e, c) == "accept" {
			w("\tif %s(0, 0, false) = %d then reject;", fn, resReject)
		} else {
			w("\tif %s(0, 0, false) != %d then reject;", fn, resAccept)
		}
	}
	w("\taccept;")
	w("}")
	w("")
	var own []string
	var sel []string
	def := "0.0.0.0/0"
	if fam == 6 {
		def = "::/0"
	}
	for _, rd := range words(in.Get("redistribute")) {
		switch rd {
		case "connected":
			sel = append(sel, "source = RTS_DEVICE")
		case "bgp":
			sel = append(sel, "source = RTS_BGP")
		default:
			sel = append(sel, fmt.Sprintf("(source = RTS_INHERIT && krt_source = %d)", KernelOrigin[rd]))
		}
	}
	switch in.Get("originate-default").Str() {
	case "if-installed":
		sel = append(sel, "(net = "+def+" && source != RTS_STATIC)")
	case "always":
		sel = append(sel, "net = "+def)
		own = append(own, g.placeholder("def", g.table(in.Get("routing-table").Str(), fam), fam, def)...)
	}
	w("filter %s {", outF)
	// OSPF's own routes are never exported back: BIRD does that itself.
	w("	%s", placeholderGuard(own))
	selected := "false"
	if len(sel) > 0 {
		selected = strings.Join(sel, " || ")
	}
	if c := in.Get("out-filter").Str(); c != "" {
		fn := outFn
		w("\tif %s then {", selected)
		w("\t\tif %s(0, 0, true) = %d then reject;", fn, resReject)
		w("\t} else {")
		if ChainDefault(g.e, c) == "accept" {
			w("\t\tif %s(0, 0, true) = %d then reject;", fn, resReject)
		} else {
			w("\t\tif %s(0, 0, true) != %d then reject;", fn, resAccept)
		}
		w("\t}")
	} else {
		w("\tif !(%s) then reject;", selected)
	}
	metric := in.Get("redistribute-metric").Int()
	if in.Get("redistribute-metric-type").Str() == "1" {
		w("\tif !defined(ospf_metric1) then ospf_metric1 = %d;", metric)
	} else {
		w("\tif !defined(ospf_metric2) then ospf_metric2 = %d;", metric)
	}
	w("\tif !defined(ospf_tag) then ospf_tag = %d;", in.Get("redistribute-tag").Int())
	w("\taccept;")
	w("}")
	w("")
	g.filters.WriteString(buf.String())
}

// bfd writes the BFD protocol when anything asks for it.
func (g *gen) bfd() {
	rows := g.rows(routing.BFDPath)
	wanted := len(rows) > 0
	for _, p := range g.rows(routing.BGPPeerPath) {
		if v, _ := routing.PeerValue(g.reg, g.e.Config, rowOf(g.e, p), "use-bfd"); v.Str() != "no" {
			wanted = true
		}
	}
	for _, ir := range g.rows(routing.OSPFInterfacePath) {
		if ir.Get("use-bfd").Bool() {
			wanted = true
		}
	}
	if !wanted {
		return
	}
	bird := g.e.Rows(routing.BirdPath)[0]
	var b strings.Builder
	w := func(depth int, f string, a ...any) {
		fmt.Fprintf(&b, strings.Repeat("\t", depth)+f+"\n", a...)
	}
	b.WriteString("protocol bfd bfd_main {\n")
	w(1, "vrf default;")
	// proto/bfd/config.Y: bfd_proto_start looks for a group named express, then this item, if
	// present, sets the protocol's group; the protocol's end refuses it with neither. Round 3 found
	// this line missing, and "Express thread group not configured" with it.
	w(1, "express thread group fw_express;")
	if acc := words(bird.Get("bfd-accept")); len(acc) > 0 {
		w(1, "accept %s;", strings.Join(acc, " ")) // bfd_accept items aren't comma separated
	}
	w(1, "strict bind %s;", yesno(bird.Get("bfd-strict-bind").Bool()))
	w(1, "zero udp6 checksum rx %s;", yesno(bird.Get("bfd-zero-udp6-checksum-rx").Bool()))
	params := func(r schema.EffRow, depth int) {
		w(depth, "min rx interval %s;", birdDur(r.Get("min-rx")))
		w(depth, "min tx interval %s;", birdDur(r.Get("min-tx")))
		w(depth, "idle tx interval %s;", birdDur(r.Get("idle-tx")))
		w(depth, "multiplier %d;", r.Get("multiplier").Int())
		// Only "yes" is written. BIRD 3.4.0 takes an explicit "passive no" for passive too: a session of a block that
		// says it sends nothing until the neighbour does, so two boxes at the default never came up (BFD-PASSIVE-1).
		if r.Get("passive").Bool() {
			w(depth, "passive yes;")
		}
		if a := r.Get("authentication").Str(); a != "none" {
			w(depth, "authentication %s;", strings.ReplaceAll(a, "-", " "))
			id := r.Get("password-id").Int()
			if id == 0 {
				id = 1
			}
			w(depth, "password %s { id %d; };", g.secret(r.Get("password")), id)
		}
	}
	catchAll, haveMulti := false, false
	for _, r := range rows {
		switch r.Get("scope").Str() {
		case "interface":
			pats := words(r.Get("interfaces"))
			if len(pats) == 0 {
				pats = []string{"*"}
			}
			// A block with an exclusion leaves the excluded interface to the next block.
			if slices.Contains(pats, "*") && !slices.ContainsFunc(pats, func(s string) bool { return strings.HasPrefix(s, "-") }) {
				catchAll = true
			}
			w(1, "interface %s {", g.ifacePatterns(pats, nil))
			params(r, 2)
			w(1, "};")
		case "multihop":
			haveMulti = true
			w(1, "multihop {")
			params(r, 2)
			w(1, "};")
		}
	}
	// The implicit blocks: a session no block matches runs on BIRD's own values, 10 ms and a multiplier of 5,
	// which are too fast for PPP, so what no block of the operator's covers gets /routing/bfd's defaults. BIRD takes the
	// first block that matches, so the operator's still win.
	implicit := func(kind string) {
		w(1, "# implicit: no /routing/bfd row covers this, so its defaults")
		w(1, "%s {", kind)
		w(2, "min rx interval 300 ms;")
		w(2, "min tx interval 300 ms;")
		w(2, "idle tx interval 1 s;")
		w(2, "multiplier 3;")
		w(1, "};")
	}
	if !catchAll {
		implicit("interface \"*\"")
	}
	if !haveMulti {
		implicit("multihop")
	}
	var neigh []string
	for _, r := range rows {
		if r.Get("scope").Str() != "neighbor" {
			continue
		}
		s := "neighbor " + bfdAddress(r.Get("neighbor-address").Str())
		if d := r.Get("neighbor-interface").Str(); d != "" {
			s += " dev " + g.quote(d)
		}
		if l := r.Get("neighbor-local-address").Str(); l != "" {
			na, _ := netip.ParseAddr(strings.SplitN(r.Get("neighbor-address").Str(), "%", 2)[0])
			if a, why := routing.ResolveLocalAddress(g.e.Config, l, na); why != "" {
				g.errorf("BFD neighbour %s: neighbor-local-address %s", r.Get("neighbor-address").Str(), why)
			} else if a.IsValid() {
				s += " local " + a.String()
			}
		}
		if r.Get("neighbor-multihop").Bool() {
			s += " multihop yes"
		}
		neigh = append(neigh, s+";")
	}
	slices.Sort(neigh)
	for _, n := range neigh {
		w(1, "%s", n)
	}
	b.WriteString("}\n\n")
	g.protos.WriteString(b.String())
	g.out.Names["bfd_main"] = Origin{Path: routing.BFDPath}
	g.out.Sessions["bfd_main"] = b.String()
}

// rpki writes one protocol per cache, and the static ROAs.
func (g *gen) rpki() {
	for _, r := range g.rows(routing.RPKIPath) {
		name := Name("rpki", r.ID)
		g.out.Names[name] = Origin{Path: routing.RPKIPath, ID: r.ID, Name: r.Get("name").Str()}
		var b strings.Builder
		w := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
		fmt.Fprintf(&b, "protocol rpki %s {\n", name)
		w("description %s;", g.quote(r.Get("name").Str()))
		w("vrf default;")
		w("roa4 { table fw_roa4; };")
		w("roa6 { table fw_roa6; };")
		w("remote %s port %d;", g.quote(r.Get("remote").Str()), r.Get("port").Int())
		if la := r.Get("local-address").Str(); la != "" {
			w("local address %s;", bfdAddress(la))
		}
		for _, f := range []string{"refresh", "retry", "expire"} {
			keep := ""
			if r.Get(f + "-keep").Bool() {
				keep = " keep"
			}
			w("%s%s %d;", f, keep, r.Get(f).Int())
		}
		for _, f := range [][2]string{{"min-version", "min version"}, {"max-version", "max version"}} {
			if v := r.Get(f[0]); !v.IsZero() {
				w("%s %d;", f[1], v.Int())
			}
		}
		if r.Get("ignore-max-length").Bool() {
			w("ignore max length yes;")
		}
		if r.Get("authentication").Str() == "md5" {
			w("transport tcp { authentication md5; password %s; };", g.secret(r.Get("password")))
		} else {
			w("transport tcp { authentication none; };")
		}
		b.WriteString("}\n\n")
		g.protos.WriteString(b.String())
		g.out.Sessions[name] = b.String()
	}
	var v4, v6 []string
	for _, r := range g.rows(routing.ROAPath) {
		p := netip.MustParsePrefix(r.Get("prefix").Str())
		max := r.Get("max-length").Int()
		if max == 0 {
			max = int64(p.Bits())
		}
		line := fmt.Sprintf("\troute %s max %d as %d;\n", p.Masked(), max, r.Get("as").Int())
		if p.Addr().Is4() {
			v4 = append(v4, line)
		} else {
			v6 = append(v6, line)
		}
	}
	for _, s := range []struct {
		fam   int
		lines []string
	}{{4, v4}, {6, v6}} {
		if len(s.lines) == 0 {
			continue
		}
		slices.Sort(s.lines)
		g.statics = append(g.statics, fmt.Sprintf("protocol static roa_static%d {\n\troa%d { table fw_roa%d; };\n%s}\n\n", s.fam, s.fam, s.fam, strings.Join(s.lines, "")))
	}
}

// bfdAddress is an address written into the daemon's config as an unquoted word. It is parsed again, so
// only an address and a zone that is an interface name can come out; anything else is written as the
// address that cannot be, and the daemon refuses it, rather than carrying text into its config.
func bfdAddress(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil || (a.Zone() != "" && !schema.ValidZone(a.Zone())) {
		return "::"
	}
	return a.String()
}
