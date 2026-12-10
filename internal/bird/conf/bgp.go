package conf

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Special-purpose prefixes the guard drops on eBGP (RFC 7454, from IANA's registries). A default
// route is never among them: each is the prefix and longer.
var (
	specialV4 = []string{"0.0.0.0/8+", "10.0.0.0/8+", "100.64.0.0/10+", "127.0.0.0/8+", "169.254.0.0/16+", "172.16.0.0/12+",
		"192.0.0.0/24+", "192.0.2.0/24+", "192.88.99.0/24+", "192.168.0.0/16+", "198.18.0.0/15+", "198.51.100.0/24+",
		"203.0.113.0/24+", "224.0.0.0/4+", "240.0.0.0/4+"}
	specialV6 = []string{"::/8+", "100::/64+", "2001:2::/48+", "2001:10::/28+", "2001:db8::/32+", "2002::/16+", "3ffe::/16+",
		"3fff::/20+", "fc00::/7+", "fe80::/10+", "fec0::/10+", "ff00::/8+"}
	privateAS = "[= * [64512..65534, 4200000000..4294967294] * =]"
)

// ceaseFlag is disable-after-cease's words as bgp_cease_flag has them in 3.4.0's proto/bgp/config.Y.
var ceaseFlag = map[string]string{"admin-shutdown": "administrative shutdown", "prefix-limit": "prefix limit hit",
	"peer-deconfigured": "peer deconfigured", "admin-reset": "administrative reset", "connection-rejected": "connection rejected",
	"configuration-change": "configuration change", "connection-collision": "connection collision", "out-of-resources": "out of resources"}

// peerView reads a peer's settings as they take effect: its own, its template's, the default.
type peerView struct {
	g   *gen
	row schema.EffRow
}

func (p peerView) get(name string) schema.Value {
	v, _ := routing.PeerValue(p.g.reg, p.g.e.Config, rowOf(p.g.e, p.row), name)
	return v
}

func rowOf(e *schema.Effective, r schema.EffRow) schema.Row {
	row, _ := e.Config.Row(r.Path(), r.ID)
	return row
}

func (p peerView) set(name string) bool { return !p.get(name).IsZero() }

// peerRouterID is the router id a peer's protocol sets for itself, if any: on an HA pair, its
// instance's ha-router-id when the peer is on the active-only list, so whichever box is active
// shows its neighbour the same identifier (A-659); else the instance's own. With neither it's
// /routing/bird's, from the global line.
func peerRouterID(c *schema.Config, inst schema.EffRow, peer string) (string, bool) {
	if ha := inst.Get("ha-router-id").Str(); ha != "" && schemaha.ActiveOnlyNames(c, routing.BGPPeerPath)[peer] {
		return ha, true
	}
	if rid := inst.Get("router-id").Str(); rid != "" && rid != "auto" {
		return rid, true
	}
	return "", false
}

// PeerRouterID is the router id a BGP peer's session uses on this box: its own as peerRouterID
// has it, else /routing/bird's resolved as the global line is, which is RouterIDRef when it's the
// box's own made-once value. Empty for a peer with no instance.
func PeerRouterID(e *schema.Effective, peer schema.EffRow) string {
	in, ok := routing.PeerInstance(e.Config, rowOf(e, peer))
	if !ok {
		return ""
	}
	inst, ok := e.Row(routing.BGPInstancePath, in.ID)
	if !ok {
		return ""
	}
	if rid, own := peerRouterID(e.Config, inst, peer.Get("name").Str()); own {
		return rid
	}
	if v := e.Rows(routing.BirdPath)[0].Get("router-id").Str(); v != "" && v != "auto" {
		return v
	}
	if a, ok := LoopbackRouterID(e.Config); ok {
		return a
	}
	return RouterIDRef
}

func (g *gen) bgp() {
	peers := g.rows(routing.BGPPeerPath)
	if len(peers) == 0 {
		return
	}
	for _, pr := range peers {
		g.peer(peerView{g, pr})
	}
}

func (g *gen) peer(p peerView) {
	row := rowOf(g.e, p.row)
	in, ok := routing.PeerInstance(g.e.Config, row)
	if !ok {
		g.errorf("peer %s has no instance", p.row.Get("name").Str())
		return
	}
	inst, _ := g.e.Row(routing.BGPInstancePath, in.ID)
	name := Name("bgp", p.row.ID)
	g.out.Names[name] = Origin{Path: routing.BGPPeerPath, ID: p.row.ID, Name: p.row.Get("name").Str()}
	ebgp := routing.IsEBGP(g.reg, g.e.Config, row)
	localAS := p.get("local-as")
	if localAS.IsZero() {
		localAS = inst.Get("as")
	}
	fams := routing.PeerFamilies(g.reg, g.e.Config, row)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	fmt.Fprintf(&b, "protocol bgp %s {\n", name)
	w("description %s;", g.quote(p.row.Get("name").Str()))
	w("vrf default;")
	disabled := !inst.Enabled() || routing.PeerTemplateDisabled(g.e.Config, row)
	if c := p.get("check").Str(); c != "" && g.in.ChecksDown[c] {
		w("# check %s is down", strings.ToLower(c))
		disabled = true
	}
	// Router id: an active-only peer's ha-router-id on a pair, else the instance's, else
	// /routing/bird's, which the global line has.
	if rid, own := peerRouterID(g.e.Config, inst, p.row.Get("name").Str()); own {
		w("router id %s;", rid)
	}
	local := "local"
	// An interface is resolved to its address; what can't be is an error, never a setting left out.
	if la := p.get("local-address").Str(); la != "auto" && la != "" {
		ra, _ := routing.SplitPeerAddress(p.row.Get("remote-address").Str())
		a, why := routing.ResolveLocalAddress(g.e.Config, la, ra)
		if why != "" {
			g.errorf("peer %s: local-address %s", p.row.Get("name").Str(), why)
		} else if a.IsValid() {
			local += " " + a.String()
		}
	}
	if lp := p.get("local-port").Int(); lp != 179 {
		local += fmt.Sprintf(" port %d", lp)
	}
	w("%s as %d;", local, localAS.Int())
	ra := p.row.Get("remote-address").Str()
	addr, dev := routing.SplitPeerAddress(ra)
	neighbor := ra
	if strings.HasPrefix(ra, "peer%") {
		ll := g.in.PeerLinkLocal[dev]
		if ll == "" {
			w("# waiting for %s's far end link-local address", dev)
			neighbor = "fe80::1"
			disabled = true
		} else {
			neighbor = ll
		}
	} else if addr.IsValid() {
		// No %iface: ipa_scope in conf/confbase.Y takes a symbol, which an interface name like
		// wan.10 isn't. The interface line below says it.
		neighbor = addr.String()
	}
	// With local-address auto the session's source is the one the kernel picks for the neighbour, written as BIRD's
	// source address: BIRD alone binds nothing, and with two addresses of the box in one subnet the kernel may pick
	// a different one than the status shows (BGP-AUTOSRC-1). Not for a link-local neighbour or one on an interface.
	if la := p.get("local-address").Str(); (la == "auto" || la == "") && g.in.AutoSource != nil && addr.IsValid() && dev == "" &&
		p.get("source-interface").Str() == "" {
		src := g.in.AutoSource(addr.Unmap())
		if g.out.AutoSrc == nil {
			g.out.AutoSrc = map[string]string{}
		}
		if src.IsValid() {
			w("source address %s;", src.Unmap())
			g.out.AutoSrc[addr.Unmap().String()] = src.Unmap().String()
		} else {
			g.out.AutoSrc[addr.Unmap().String()] = ""
		}
	}
	remote := txt(p.get("remote-as"))
	nl := "neighbor " + neighbor
	if rp := p.get("remote-port").Int(); rp != 179 {
		nl += fmt.Sprintf(" port %d", rp)
	}
	// bgp_nbr_opts in proto/bgp/config.Y: "AS expr", or INTERNAL or EXTERNAL on their own.
	if remote == "internal" || remote == "external" {
		w("%s %s;", nl, remote)
	} else {
		w("%s as %s;", nl, remote)
	}
	if si := p.get("source-interface").Str(); si != "" {
		w("interface %s;", g.quote(si))
	} else if dev != "" {
		w("interface %s;", g.quote(dev))
	}
	if p.get("onlink").Bool() {
		w("onlink yes;")
	}
	switch mh := p.get("multihop").Str(); {
	case mh == "yes" || mh == "auto" && !ebgp:
		if t := p.get("ttl"); !t.IsZero() {
			w("multihop %d;", t.Int())
		} else {
			w("multihop;")
		}
	default:
		w("direct;")
	}
	w("ttl security %s;", yesno(p.get("ttl-security").Bool()))
	switch auth := p.get("authentication").Str(); {
	case auth == "ao":
		g.aoKeys(&b, p.row.ID)
	case auth == "md5" || auth == "auto" && p.set("password"):
		// Said outright: with a password and no authentication line, BIRD warns it assumes MD5.
		w("authentication md5;")
		w("password %s;", g.secret(p.get("password")))
	}
	if p.get("passive").Bool() {
		w("passive yes;")
	}
	w("hold time %d;", p.get("hold-time").Int())
	for _, f := range [][2]string{{"keepalive-time", "keepalive time"}, {"min-hold-time", "min hold time"}, {"min-keepalive-time", "min keepalive time"},
		{"send-hold-time", "send hold time"}, {"startup-hold-time", "startup hold time"}, {"connect-retry", "connect retry time"},
		{"connect-delay", "connect delay time"}, {"error-forget-time", "error forget time"}} {
		if v := p.get(f[0]); !v.IsZero() {
			w("%s %d;", f[1], v.Int())
		}
	}
	w("error wait time %s;", p.get("error-wait-time").Str())
	w("disable after error %s;", yesno(p.get("disable-after-error").Bool()))
	if c := words(p.get("disable-after-cease")); len(c) > 0 {
		if slices.Contains(c, "all") {
			w("disable after cease yes;")
		} else {
			w("disable after cease { %s };", strings.Join(mapStrings(c, func(s string) string { return ceaseFlag[s] }), ", "))
		}
	}
	switch p.get("check-link").Str() {
	case "yes":
		w("check link yes;")
	case "no":
		w("check link no;")
	}
	// BIRD refuses strict bind with no local address or interface; validation refuses it too.
	if sb := p.get("strict-bind").Bool(); !sb || p.get("local-address").Str() != "auto" || p.get("source-interface").Str() != "" || dev != "" {
		w("strict bind %s;", yesno(sb))
	}
	w("free bind %s;", yesno(p.get("free-bind").Bool()))
	w("tx size warning %d;", p.get("tx-size-warning").Int())
	switch p.get("use-bfd").Str() {
	case "yes":
		w("bfd on;")
	case "graceful":
		w("bfd graceful;")
	}
	var bfd []string
	for _, f := range [][2]string{{"bfd-min-rx", "min rx interval"}, {"bfd-min-tx", "min tx interval"}, {"bfd-idle-tx", "idle tx interval"}} {
		if v := p.get(f[0]); !v.IsZero() {
			bfd = append(bfd, f[1]+" "+birdDur(v)+";")
		}
	}
	if v := p.get("bfd-multiplier"); !v.IsZero() {
		bfd = append(bfd, fmt.Sprintf("multiplier %d;", v.Int()))
	}
	// Only "yes" is written: BIRD 3.4.0 reads an explicit "passive no" as passive (BFD-PASSIVE-1).
	if v := p.get("bfd-passive"); !v.IsZero() && v.Bool() {
		bfd = append(bfd, "passive yes;")
	}
	if len(bfd) > 0 && p.get("use-bfd").Str() != "no" {
		w("bfd { %s };", strings.Join(bfd, " "))
	}
	// Best path options, from the instance.
	w("path metric %s;", yesno(!inst.Get("ignore-as-path-len").Bool()))
	w("med metric %s;", yesno(inst.Get("med-metric").Bool()))
	w("deterministic med %s;", yesno(inst.Get("deterministic-med").Bool()))
	w("igp metric %s;", yesno(inst.Get("igp-metric").Bool()))
	w("prefer older %s;", yesno(inst.Get("prefer-older").Bool()))
	if v := inst.Get("confederation"); !v.IsZero() {
		w("confederation %d;", v.Int())
		w("confederation member %s;", yesno(p.get("confederation-member").Bool()))
	}
	if p.get("route-reflector-client").Bool() {
		w("rr client;")
	}
	cid := p.get("cluster-id")
	if cid.IsZero() {
		cid = inst.Get("cluster-id")
	}
	if !cid.IsZero() {
		w("rr cluster id %s;", cid.Str())
	}
	if p.get("route-server-client").Bool() {
		w("rs client;")
	}
	w("enable route refresh %s;", yesno(p.get("route-refresh").Bool()))
	w("enable enhanced route refresh %s;", yesno(p.get("enhanced-route-refresh").Bool()))
	w("enable as4 %s;", yesno(p.get("enable-as4").Bool()))
	w("enable extended messages %s;", yesno(p.get("extended-messages").Bool()))
	w("require extended messages %s;", yesno(p.get("require-extended-messages").Bool()))
	w("capabilities %s;", yesno(p.get("capabilities").Bool()))
	w("interpret communities %s;", yesno(p.get("interpret-communities").Bool()))
	w("advertise hostname %s;", yesno(p.get("advertise-hostname").Bool()))
	switch gr := p.get("graceful-restart").Str(); gr {
	case "yes":
		w("graceful restart yes;")
	case "no":
		w("graceful restart no;")
	default:
		w("graceful restart aware;")
	}
	w("graceful restart time %d;", p.get("graceful-restart-time").Int())
	w("require graceful restart %s;", yesno(p.get("require-graceful-restart").Bool()))
	for _, f := range [][2]string{{"min-graceful-restart-time", "min graceful restart time"}, {"max-graceful-restart-time", "max graceful restart time"},
		{"min-long-lived-stale-time", "min long lived stale time"}, {"max-long-lived-stale-time", "max long lived stale time"}} {
		if v := p.get(f[0]); !v.IsZero() {
			w("%s %d;", f[1], v.Int())
		}
	}
	switch ll := p.get("long-lived-graceful-restart").Str(); ll {
	case "yes":
		w("long lived graceful restart yes;")
	case "aware":
		w("long lived graceful restart aware;")
	default:
		w("long lived graceful restart no;")
	}
	w("long lived stale time %d;", p.get("long-lived-stale-time").Int())
	w("require long lived graceful restart %s;", yesno(p.get("require-long-lived-graceful-restart").Bool()))
	w("default bgp_local_pref %d;", p.get("default-local-pref").Int())
	w("allow bgp_local_pref %s;", yesno(p.get("allow-local-pref").Bool()))
	w("default bgp_med %d;", p.get("default-med").Int())
	w("allow bgp_med %s;", yesno(p.get("allow-med").Bool()))
	if role := p.get("role").Str(); role != "none" {
		w("local role %s;", strings.ReplaceAll(role, "-", "_"))
	}
	w("require roles %s;", yesno(p.get("require-role").Bool()))
	switch a := txt(p.get("allow-as-in")); a {
	case "any":
		w("allow local as;")
	case "0", "":
	default:
		w("allow local as %s;", a)
	}
	w("allow as sets %s;", yesno(p.get("allow-as-sets").Bool()))
	// bgp_postconfig in proto/bgp/bgp.c refuses it on iBGP ("Enforce first AS check is requires
	// EBGP sessions", round 4), where internal is local AS equal to remote AS, which is !ebgp here.
	if ebgp {
		w("enforce first as %s;", yesno(p.get("enforce-first-as").Bool()))
	}
	if d := words(p.get("debug")); len(d) > 0 {
		w("debug { %s };", strings.Join(d, ", "))
	} else {
		// states, so the core sees every change in the log: flaps, history and notifications.
		w("debug { states };")
	}
	if disabled || !p.row.Enabled() {
		w("disabled yes;")
	}
	for _, fam := range []int{4, 6} {
		if !slices.Contains(fams, fmt.Sprintf("ipv%d", fam)) {
			continue
		}
		g.channel(&b, p, fam, ebgp, localAS.Int(), inst)
	}
	b.WriteString("}\n\n")
	g.protos.WriteString(b.String())
	g.out.Sessions[name] = b.String()
}

func (g *gen) aoKeys(b *strings.Builder, peerID string) {
	fmt.Fprintf(b, "\tauthentication ao;\n\tkeys {\n")
	for _, k := range g.rows(routing.BGPAOKeyPath) {
		if k.Get("peer").Str() != peerID {
			continue
		}
		fmt.Fprintf(b, "\t\tkey {\n")
		if id := k.Get("key-id"); !id.IsZero() {
			fmt.Fprintf(b, "\t\t\tid %d;\n", id.Int())
		} else {
			fmt.Fprintf(b, "\t\t\tsend id %d;\n\t\t\trecv id %d;\n", k.Get("send-id").Int(), k.Get("recv-id").Int())
		}
		fmt.Fprintf(b, "\t\t\tsecret %s;\n", g.secret(k.Get("secret")))
		fmt.Fprintf(b, "\t\t\talgorithm %s;\n", strings.ReplaceAll(k.Get("algorithm").Str(), "-", " "))
		if k.Get("preferred").Bool() {
			fmt.Fprintf(b, "\t\t\tpreferred;\n")
		}
		if k.Get("deprecated").Bool() {
			fmt.Fprintf(b, "\t\t\tdeprecated;\n")
		}
		fmt.Fprintf(b, "\t\t};\n")
	}
	fmt.Fprintf(b, "\t};\n")
}

// ReceiveLimit is a peer's receive limit for a family, with where it came from (A-356).
func ReceiveLimit(e *schema.Effective, peer schema.Row, fam int) (int64, string) {
	field := "receive-limit"
	if fam == 6 {
		field = "receive-limit-ipv6"
	}
	v, src := routing.PeerValue(e.Registry, e.Config, peer, field)
	switch txt(v) {
	case "none":
		return 0, src
	case "auto", "":
	default:
		return v.Int(), src
	}
	if !routing.IsEBGP(e.Registry, e.Config, peer) {
		return 0, "none on iBGP"
	}
	chain, _ := routing.PeerValue(e.Registry, e.Config, peer, "in-filter")
	if fam == 6 {
		if c, _ := routing.PeerValue(e.Registry, e.Config, peer, "in-filter-ipv6"); !c.IsZero() {
			chain = c
		}
	}
	if NamedOnly(e, chain.Str()) {
		return 1000, "auto: the chain accepts only defaults or named prefixes"
	}
	if fam == 4 {
		return 1200000, "auto"
	}
	return 300000, "auto"
}

// NamedOnly says a chain accepts only routes it names by prefix: every accepting row matches
// prefixes, and its default is reject.
func NamedOnly(e *schema.Effective, chain string) bool {
	if chain == "" || ChainDefault(e, chain) == "accept" {
		return false
	}
	any := false
	for _, r := range e.Rows(routing.FilterPath) {
		if r.Get("chain").Str() != chain || !r.Enabled() {
			continue
		}
		switch r.Get("action").Str() {
		case "accept", "jump", "raw":
			if r.Get("action").Str() != "accept" || len(r.Get("match-prefix").Items()) == 0 && len(r.Get("match-prefix-list").Items()) == 0 {
				return false
			}
			for _, p := range words(r.Get("match-prefix")) {
				if strings.HasSuffix(p, "+") || strings.Contains(p, "{") {
					return false
				}
			}
			if len(r.Get("match-prefix-list").Items()) > 0 {
				return false
			}
			any = true
		}
	}
	return any
}

// channel writes a peer's channel for a family, with its import and export filters.
func (g *gen) channel(b *strings.Builder, p peerView, fam int, ebgp bool, localAS int64, inst schema.EffRow) {
	// The AS the box's own routes are originated in: the confederation's when the instance is in one, else
	// the local AS. A route with no ordinary AS in its path (an iBGP route, or one from another sub-AS of the
	// confederation, whose path holds confederation segments alone) has this origin.
	ownAS := localAS
	if c := inst.Get("confederation"); !c.IsZero() {
		ownAS = c.Int()
	}
	// A confederation member in another sub-AS is external to the session and interior to the AS: its routes
	// are the confederation's own, so the external guard, the external distance and rov=auto's external
	// default do not apply to it.
	ext := ebgp && !(!inst.Get("confederation").IsZero() && p.get("confederation-member").Bool())
	name := Name("bgp", p.row.ID)
	w := func(f string, a ...any) { fmt.Fprintf(b, "\t\t"+f+"\n", a...) }
	fmt.Fprintf(b, "\tipv%d {\n", fam)
	tref := p.get("routing-table").Str()
	if tref == "" {
		tref = inst.Get("routing-table").Str()
	}
	w("table %s;", g.table(tref, fam))
	if it := p.get("igp-table").Str(); it != "" {
		w("igp table %s;", g.table(it, fam))
	}
	inF, outF := fmt.Sprintf("%s_in%d", name, fam), fmt.Sprintf("%s_out%d", name, fam)
	g.importFilter(inF, p, fam, ebgp, ext, localAS, ownAS)
	// The AS the neighbour sees the box as: the confederation's to a peer outside it, else the local AS.
	seenAS := localAS
	if c := inst.Get("confederation"); !c.IsZero() && !p.get("confederation-member").Bool() {
		seenAS = c.Int()
	}
	g.exportFilter(outF, p, fam, ebgp, localAS, seenAS, ownAS)
	w("import filter %s;", inF)
	w("export filter %s;", outF)
	switch v := p.get("next-hop-self").Str(); v {
	case "yes":
		w("next hop self yes;")
	case "ibgp", "ebgp":
		w("next hop self %s;", v)
	}
	switch v := p.get("next-hop-keep").Str(); v {
	case "yes":
		w("next hop keep yes;")
	case "ibgp", "ebgp":
		w("next hop keep %s;", v)
	}
	for _, a := range words(p.get("next-hop-address")) {
		if famOf(a) == fam {
			w("next hop address %s;", a)
		}
	}
	if fam == 6 {
		w("next hop prefer %s;", p.get("next-hop-prefer").Str())
		w("link local next hop format %s;", p.get("link-local-next-hop-format").Str())
	}
	switch v := p.get("gateway-mode").Str(); v {
	case "direct", "recursive":
		w("gateway %s;", v)
	}
	if fam == 4 && p.get("extended-next-hop").Bool() {
		w("extended next hop yes;")
	}
	if v := p.get("add-paths").Str(); v != "no" {
		w("add paths %s;", v)
		w("require add paths %s;", yesno(p.get("require-add-paths").Bool()))
	}
	if slices.Contains(words(p.get("family-mandatory")), fmt.Sprintf("ipv%d", fam)) {
		w("mandatory yes;")
	}
	if v := p.get("input-limit"); !v.IsZero() {
		w("import limit %d action %s;", v.Int(), limitAction(p.get("input-limit-action").Str()))
	}
	if n, _ := ReceiveLimit(g.e, rowOf(g.e, p.row), fam); n > 0 {
		w("receive limit %d action %s;", n, limitAction(p.get("receive-limit-action").Str()))
	}
	if v := p.get("export-limit"); !v.IsZero() {
		w("export limit %d action %s;", v.Int(), limitAction(p.get("export-limit-action").Str()))
	}
	w("import keep filtered %s;", yesno(p.get("keep-filtered").Bool()))
	w("import table %s;", yesno(p.get("import-table").Bool()))
	w("export table %s;", yesno(p.get("export-table").Bool()))
	fmt.Fprintf(b, "\t};\n")
}

func limitAction(a string) string {
	if a == "" {
		return "disable"
	}
	return a
}

// distance is the BGP distance for a peer, and its kernel metric and BIRD preference.
func distance(inst schema.EffRow, ebgp bool) (int64, int64) {
	d := inst.Get("distance-internal").Int()
	if ebgp {
		d = inst.Get("distance-external").Int()
	}
	return d*1000 + RankBGP, 1024 - 2*d
}

// ext is ebgp less a confederation member (channel); ownAS is the origin of a path with no ordinary AS.
func (g *gen) importFilter(name string, p peerView, fam int, ebgp, ext bool, localAS, ownAS int64) {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	fmt.Fprintf(&b, "filter %s {\n", name)
	row := rowOf(g.e, p.row)
	inst, _ := routing.PeerInstance(g.e.Config, row)
	ie, _ := g.e.Row(routing.BGPInstancePath, inst.ID)
	metric, pref := distance(ie, ext)
	// The distance first, so a chain's set-distance wins.
	w("preference = %d;", pref)
	w("krt_metric = %d;", metric)
	if ext && p.get("guard").Bool() {
		g.guard(&b, p, fam, localAS)
	}
	// RPKI rejection stands on its own setting, not on the guard: guard=no leaves it on, and rov=yes works on
	// iBGP.
	if g.rov(p, ext) {
		if ext {
			w("if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;", fam)
		} else {
			// A route another router of the AS started has an empty path, whose last AS BIRD reads as 0, and 0
			// can never be valid: those routes are checked against the AS's own. In a confederation
			// that is the confederation's AS, not the sub-AS, and a path of confederation segments alone has
			// length 0 too while its last AS is a sub-AS.
			w("if bgp_path.len = 0 then {")
			w("\tif roa_check(fw_roa%d, net, %d) = ROA_INVALID then reject;", fam, ownAS)
			w("} else if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;", fam)
		}
	}
	chain := p.get("in-filter").Str()
	if fam == 6 && p.set("in-filter-ipv6") {
		chain = p.get("in-filter-ipv6").Str()
	}
	if chain != "" {
		fn := g.chain(chain, fam)
		if ChainDefault(g.e, chain) == "accept" {
			w("if %s(%d, %d, false) = %d then reject;", fn, localAS, ownAS, resReject)
		} else {
			w("if %s(%d, %d, false) != %d then reject;", fn, localAS, ownAS, resAccept)
		}
	} else if ebgp {
		w("reject;") // RFC 8212, never reached: validation refuses it
	}
	if v := p.get("input-local-pref"); !v.IsZero() {
		w("bgp_local_pref = %d;", v.Int())
	}
	if ebgp && p.get("honour-graceful-shutdown").Bool() {
		w("if (65535,0) ~ bgp_community then bgp_local_pref = 0;")
	}
	if ebgp && p.get("accept-blackhole").Bool() {
		// RFC 7999: only for what the chain accepted, which is what the peer may announce.
		w("if (65535,666) ~ bgp_community then { dest = RTD_BLACKHOLE; bgp_community.add((65535,65281)); }")
	}
	w("if fw_gshut = 1 then bgp_local_pref = 0;")
	w("accept;")
	b.WriteString("}\n\n")
	g.filters.WriteString(b.String())
}

// guard is RFC 7454's inbound guard, ahead of the peer's chain.
func (g *gen) guard(b *strings.Builder, p peerView, fam int, localAS int64) {
	w := func(f string, a ...any) { fmt.Fprintf(b, "\t"+f+"\n", a...) }
	w("# guard (RFC 7454)")
	if p.get("guard-special-purpose").Bool() {
		set := specialV4
		if fam == 6 {
			set = specialV6
		}
		w("if net ~ [ %s ] then reject;", strings.Join(set, ", "))
	}
	if fam == 4 {
		w("if net.len > %d then reject;", p.get("max-prefix-length").Int())
	} else {
		w("if net.len > %d then reject;", p.get("max-prefix-length-ipv6").Int())
	}
	if p.get("guard-own-prefixes").Bool() {
		var own []string
		for _, n := range words(p.get("network")) {
			if famOf(n) == fam {
				own = append(own, n+"+")
			}
		}
		if len(own) > 0 {
			w("if net ~ [ %s ] then reject;", strings.Join(own, ", "))
		}
	}
	switch gp := p.get("guard-private-as").Str(); {
	case gp == "yes", gp == "auto" && p.get("role").Str() != "customer" && p.get("role").Str() != "rs-client":
		w("if bgp_path ~ %s then reject;", privateAS)
	}
	if scrubOwnCommunities(p) {
		// A standard community carries a two-octet AS, so a four-octet one has none to scrub; a large
		// community carries any.
		if localAS <= 65535 {
			if c := ownCommunities(localAS, words(p.get("keep-own-communities"))); c != "" {
				w("bgp_community.delete([ %s ]);", c)
			}
		}
		if c := ownLargeCommunities(localAS, words(p.get("keep-own-large-communities"))); c != "" {
			w("bgp_large_community.delete([ %s ]);", c)
		}
	}
}

// scrubOwnCommunities says the guard removes the box's own communities from what this peer sends:
// yes and no are as written, and auto leaves a customer and a route-server client alone, whose own
// communities are how they ask for something (as guard-private-as does for private ASNs).
func scrubOwnCommunities(p peerView) bool {
	switch p.get("scrub-own-communities").Str() {
	case "yes":
		return true
	case "no":
		return false
	}
	r := p.get("role").Str()
	return r != "customer" && r != "rs-client"
}

// rov says RPKI-invalid routes are rejected for this peer (A-358).
func (g *gen) rov(p peerView, ebgp bool) bool {
	// A static ROA fills the same tables a cache does.
	if len(g.rows(routing.RPKIPath)) == 0 && len(g.rows(routing.ROAPath)) == 0 {
		return false
	}
	switch p.get("rov").Str() {
	case "yes":
		return true
	case "no":
		return false
	}
	return ebgp && g.e.Rows(routing.BirdPath)[0].Get("rov").Bool()
}

// ownCommunities is (as, *) less the communities kept, as ranges.
func ownCommunities(as int64, keep []string) string {
	var lows []int
	for _, k := range keep {
		a, b, ok := strings.Cut(k, ":")
		var ka, kb int
		if !ok || fmt.Sprint(as) != a {
			continue
		}
		fmt.Sscan(a, &ka)
		if _, err := fmt.Sscan(b, &kb); err == nil {
			lows = append(lows, kb)
		}
	}
	slices.Sort(lows)
	lows = slices.Compact(lows)
	var parts []string
	next := 0
	for _, l := range lows {
		if l > next {
			parts = append(parts, fmt.Sprintf("(%d, %d..%d)", as, next, l-1))
		}
		next = l + 1
	}
	if next <= 65535 {
		parts = append(parts, fmt.Sprintf("(%d, %d..65535)", as, next))
	}
	return strings.Join(parts, ", ")
}

// ownLargeCommunities is (as, any, any) less the large communities kept, as ranges: the second parts no
// kept community has, then for each second part a kept community has, the third parts it doesn't.
// A kept community of another AS, or one with a wildcard, is not a kept community of this box's. BIRD takes a
// range in the second part only with a wildcard after it, and a range in the third beside fixed parts.
func ownLargeCommunities(as int64, keep []string) string {
	const top = 4294967295
	kept := map[uint64][]uint64{}
	for _, k := range keep {
		f := strings.Split(k, ":")
		if len(f) != 3 || f[0] != fmt.Sprint(as) {
			continue
		}
		b, errB := strconv.ParseUint(f[1], 10, 32)
		c, errC := strconv.ParseUint(f[2], 10, 32)
		if errB != nil || errC != nil {
			continue
		}
		kept[b] = append(kept[b], c)
	}
	// gaps writes the values 0..top not in vs as (lo..hi) pieces, each handed to f.
	gaps := func(vs []uint64, f func(lo, hi uint64) string) []string {
		slices.Sort(vs)
		vs = slices.Compact(vs)
		var out []string
		next := uint64(0)
		for _, v := range vs {
			if v > next {
				out = append(out, f(next, v-1))
			}
			next = v + 1
		}
		if next <= top {
			out = append(out, f(next, top))
		}
		return out
	}
	if len(kept) == 0 {
		return fmt.Sprintf("(%d, *, *)", as)
	}
	var seconds []uint64
	for b := range kept {
		seconds = append(seconds, b)
	}
	parts := gaps(seconds, func(lo, hi uint64) string { return fmt.Sprintf("(%d, %d..%d, *)", as, lo, hi) })
	slices.Sort(seconds)
	for _, b := range seconds {
		parts = append(parts, gaps(kept[b], func(lo, hi uint64) string { return fmt.Sprintf("(%d, %d, %d..%d)", as, b, lo, hi) })...)
	}
	return strings.Join(parts, ", ")
}

// exportFilter: network, default-originate and redistribute select, then the chain (A-626), then
// prepends, communities and MED.
// seenAS is the AS the neighbour sees the box as, which as-override puts in place of its own.
func (g *gen) exportFilter(name string, p peerView, fam int, ebgp bool, localAS, seenAS, ownAS int64) {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	fmt.Fprintf(&b, "filter %s {\n", name)
	asOverride := p.get("as-override").Bool() && p.get("remote-as").Int() > 0
	if asOverride {
		// declarations come first in a filter's body
		w("int ao_n;")
		w("bgppath ao_r;")
		w("bgppath ao_p;")
	}
	var nets, longer []string
	for _, n := range words(p.get("network")) {
		if famOf(n) != fam {
			continue
		}
		nets = append(nets, n)
		pp := netip.MustParsePrefix(n)
		if pp.Bits() < pp.Addr().BitLen() {
			longer = append(longer, fmt.Sprintf("%s{%d,%d}", n, pp.Bits()+1, pp.Addr().BitLen()))
		}
	}
	// own are this peer's own placeholder prefixes, the only statics its filter may send (ownPlaceholders).
	var own []string
	var sel []string
	if len(nets) > 0 {
		s := "net ~ [ " + strings.Join(nets, ", ") + " ]"
		if p.get("network-require-route").Bool() {
			// A connected network is a route too: BIRD's direct protocol has it as RTS_DEVICE (the
			// lab's HA pair, announcing its LAN, sent nothing while only learned routes counted).
			s += " && (source = RTS_INHERIT || source = RTS_DEVICE)"
		} else {
			s += " && (source = RTS_INHERIT || source = RTS_STATIC)"
			own = append(own, g.networkStatic(p, fam, nets)...)
		}
		sel = append(sel, s)
	}
	def := "0.0.0.0/0"
	if fam == 6 {
		def = "::/0"
	}
	switch p.get("default-originate").Str() {
	case "if-installed":
		// The box's own default, never a placeholder static.
		sel = append(sel, "(net = "+def+" && source != RTS_STATIC)")
	case "always":
		sel = append(sel, "net = "+def)
		own = append(own, g.defaultStatic(p, fam)...)
	}
	for _, rd := range words(p.get("redistribute")) {
		switch rd {
		case "connected":
			sel = append(sel, "source = RTS_DEVICE")
		case "ospf":
			sel = append(sel, "source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]")
		case "bgp":
			sel = append(sel, "source = RTS_BGP")
		default:
			sel = append(sel, fmt.Sprintf("(source = RTS_INHERIT && krt_source = %d)", KernelOrigin[rd]))
		}
	}
	w("%s", placeholderGuard(own))
	// Announced blackholes inside a network prefix go only to peers with blackhole-communities.
	bhc := words(p.get("blackhole-communities"))
	if len(longer) > 0 {
		bh := "net ~ [ " + strings.Join(longer, ", ") + " ] && dest = RTD_BLACKHOLE && source = RTS_INHERIT"
		if len(bhc) == 0 {
			w("if %s then reject;", bh)
		} else {
			w("if %s then {", bh)
			for _, c := range bhc {
				w("\tbgp_community.add(%s);", community(c))
			}
			w("\tbgp_community.add((65535,65281));")
			w("\taccept;")
			w("}")
		}
	}
	selected := "false"
	if len(sel) > 0 {
		selected = strings.Join(sel, " || ")
	}
	// An IPv6 next-hop-address goes alone. With only the channel's next hop address, BIRD sends its
	// interface's link-local beside it, and a receiver such as FRR forwards to the link-local: on an
	// HA pair the standby's own, whatever the VIP (the lab's dual-session test). Set in the filter,
	// it's sent alone (read from FRR on the lab, BIRD 3.4.0). Ahead of out-filter, so a chain's own
	// set-next-hop still wins, and never where the next hop is kept.
	if keep := p.get("next-hop-keep").Str(); fam == 6 && !(keep == "yes" || keep == "ebgp" && ebgp || keep == "ibgp" && !ebgp) {
		for _, a := range words(p.get("next-hop-address")) {
			if famOf(a) == 6 {
				w("bgp_next_hop = %s;", a)
			}
		}
	}
	chain := p.get("out-filter").Str()
	if fam == 6 && p.set("out-filter-ipv6") {
		chain = p.get("out-filter-ipv6").Str()
	}
	if chain == "" {
		w("if !(%s) then reject;", selected)
	} else {
		fn := g.chain(chain, fam)
		w("if %s then {", selected)
		w("\tif %s(%d, %d, true) = %d then reject;", fn, localAS, ownAS, resReject)
		w("} else {")
		if ChainDefault(g.e, chain) == "accept" {
			w("\tif %s(%d, %d, true) = %d then reject;", fn, localAS, ownAS, resReject)
		} else {
			w("\tif %s(%d, %d, true) != %d then reject;", fn, localAS, ownAS, resAccept)
		}
		w("}")
	}
	for i := int64(0); i < p.get("output-prepend").Int(); i++ {
		// The AS the neighbour sees, as as-override has it: BIRD takes confederation segments out only after the
		// filter, so the sub-AS put here would reach a peer outside the confederation (BGP-CONFED-PREPEND-1).
		w("bgp_path.prepend(%d);", seenAS)
	}
	for _, c := range words(p.get("output-communities")) {
		w("bgp_community.add(%s);", community(c))
	}
	for _, c := range words(p.get("output-large-communities")) {
		w("bgp_large_community.add(%s);", community(c))
	}
	for _, c := range words(p.get("output-ext-communities")) {
		w("bgp_ext_community.add(%s);", extCommunity(c))
	}
	if v := p.get("output-med"); !v.IsZero() {
		w("bgp_med = %d;", v.Int())
	}
	if p.get("remove-private-as").Bool() {
		w("bgp_path.delete([64512..65534, 4200000000..4294967294]);")
	}
	if asOverride {
		ra := p.get("remote-as").Int()
		// Each copy of the neighbour's AS becomes the local AS where it stands, and BIRD then puts the local
		// AS in front as usual, so the path keeps its length and its origin (A-2663, A-2680). BIRD has no
		// operator that replaces an AS in place, so the path is rebuilt: a for loop walks it, prepending each
		// AS (or the local one in place of the neighbour's) to an empty path, which comes out reversed, and a
		// second loop reverses it back. The walk reads every AS of every segment, sets and confederation
		// segments too, and a rebuilt path is all one sequence; .len counts a set as one and a confederation
		// segment as none, so a walk longer than .len means the path has one of those, which the rebuild would
		// flatten (a set turned into a longer sequence, a sub-AS leaked to the outside). Such a route is not
		// sent: the neighbour would drop it anyway with its own AS in the path, which is what happens without
		// as-override. Read from BIRD's source (as_path_walk, as_path_getlen) and from real routes on BIRD
		// 3.2.4 and 3.4.0.
		w("if bgp_path ~ [= * %d * =] then {", ra)
		w("	ao_n = 0;")
		w("	ao_r = +empty+;")
		w("	for int ao_a in bgp_path do {")
		w("		ao_n = ao_n + 1;")
		w("		if ao_a = %d then ao_r = ao_r.prepend(%d); else ao_r = ao_r.prepend(ao_a);", ra, seenAS)
		w("	}")
		w("	if ao_n != bgp_path.len then reject;")
		w("	ao_p = +empty+;")
		w("	for int ao_b in ao_r do ao_p = ao_p.prepend(ao_b);")
		w("	bgp_path = ao_p;")
		w("}")
	}
	if ebgp {
		w("if fw_gshut = 1 then bgp_community.add((65535,0));")
	}
	w("accept;")
	b.WriteString("}\n\n")
	g.filters.WriteString(b.String())
}

// A placeholder is a BIRD static the kernel never gets, there so a prefix with no route can still be announced.
// BIRD offers each export filter the one best route for a prefix, so two statics for one prefix in a table
// would leave all but one protocol with nothing to send. A placeholder therefore belongs to the
// table, not to a protocol: one static for each kind, table and family, shared by every protocol that asks
// for it, and each protocol's filter lets through the shared statics of its own table and still selects
// only the prefixes it asked for.
type placeholderKey struct {
	kind  string // "def" or "net"
	table string // BIRD's table name, which carries the family
	fam   int
}

// placeholder records that a protocol wants these prefixes held in a table, and returns them as the
// protocol's own placeholders for its guard (placeholderGuard).
func (g *gen) placeholder(kind, table string, fam int, prefixes ...string) []string {
	k := placeholderKey{kind, table, fam}
	if g.ph == nil {
		g.ph = map[placeholderKey]map[string]bool{}
	}
	if g.ph[k] == nil {
		g.ph[k] = map[string]bool{}
		g.placeholders++
	}
	var own []string
	for _, p := range prefixes {
		g.ph[k][p] = true
		own = append(own, table+"="+p)
	}
	return own
}

// placeholderStatics writes the shared statics, in a fixed order.
func (g *gen) placeholderStatics() {
	keys := make([]placeholderKey, 0, len(g.ph))
	for k := range g.ph {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b placeholderKey) int {
		return strings.Compare(a.kind+" "+a.table, b.kind+" "+b.table)
	})
	for _, k := range keys {
		prefixes := make([]string, 0, len(g.ph[k]))
		for p := range g.ph[k] {
			prefixes = append(prefixes, p)
		}
		slices.Sort(prefixes)
		var b strings.Builder
		name := "fw_placeholder_" + k.kind + "_" + k.table
		if k.kind == "def" {
			fmt.Fprintf(&b, "protocol static %s {\n\tipv%d { table %s; preference 1; };\n", name, k.fam, k.table)
			for _, p := range prefixes {
				fmt.Fprintf(&b, "\troute %s unreachable;\n", p)
			}
		} else {
			fmt.Fprintf(&b, "protocol static %s {\n\tipv%d { table %s; };\n", name, k.fam, k.table)
			for _, p := range prefixes {
				fmt.Fprintf(&b, "\troute %s blackhole;\n", p)
			}
		}
		b.WriteString("}\n\n")
		g.statics = append(g.statics, b.String())
	}
}

// networkStatic announces network prefixes with no route; it returns them as the peer's own placeholders.
func (g *gen) networkStatic(p peerView, fam int, nets []string) []string {
	return g.placeholder("net", g.table(g.peerTable(p), fam), fam, nets...)
}

func (g *gen) defaultStatic(p peerView, fam int) []string {
	def := "0.0.0.0/0"
	if fam == 6 {
		def = "::/0"
	}
	return g.placeholder("def", g.table(g.peerTable(p), fam), fam, def)
}

func (g *gen) peerTable(p peerView) string {
	if t := p.get("routing-table").Str(); t != "" {
		return t
	}
	if in, ok := routing.PeerInstance(g.e.Config, rowOf(g.e, p.row)); ok {
		if t := in.Get("routing-table").Str(); t != "" {
			return t
		}
	}
	return "main"
}

// placeholderGuard is the line that keeps BIRD's placeholder statics (an `always` default, a network with
// no route) to the protocol that asked for them: they sit in a shared table, and another protocol's export
// filter would otherwise take one for the box's own default, or a wide accept would send it.
// own is what placeholder gave this protocol, table=prefix entries. It is a marker until the whole config
// is known, and written only when some placeholder exists, so a config with none is unchanged
// (finishGuards).
//
// The guard is by prefix, not by static: one static of a table holds every protocol's
// prefixes of its kind, so a guard that let the static through let another peer's network
// prefixes reach a chain's other branch. A static passes only for a prefix this protocol asked a
// placeholder for, from either placeholder static of its table: BIRD offers an export the one best
// route of a prefix, and a peer's network of the default prefix (preference 200) is better than the
// always static (preference 1), so a default-originate=always protocol that took only the latter
// would announce no default.
func placeholderGuard(own []string) string {
	return "\x01guard " + strings.Join(own, " ") + "\x01"
}

var guardMark = regexp.MustCompile("(?m)^([ \t]*)\x01guard([^\x01]*)\x01\n")

// finishGuards turns the markers into the guard line, or drops them when no placeholder static exists.
func (g *gen) finishGuards(filters string) string {
	return guardMark.ReplaceAllStringFunc(filters, func(m string) string {
		if g.placeholders == 0 {
			return ""
		}
		sub := guardMark.FindStringSubmatch(m)
		byTable := map[string][]string{}
		var tables []string
		for _, e := range strings.Fields(sub[2]) {
			t, p, _ := strings.Cut(e, "=")
			if byTable[t] == nil {
				tables = append(tables, t)
			}
			if !slices.Contains(byTable[t], p) {
				byTable[t] = append(byTable[t], p)
			}
		}
		slices.Sort(tables)
		var allow []string
		for _, t := range tables {
			var names []string
			for _, kind := range []string{"def", "net"} {
				for k := range g.ph {
					if k.kind == kind && k.table == t {
						names = append(names, fmt.Sprintf("proto = %q", "fw_placeholder_"+kind+"_"+t))
					}
				}
			}
			ps := byTable[t]
			slices.Sort(ps)
			who := strings.Join(names, " || ")
			if len(names) > 1 {
				who = "(" + who + ")"
			}
			allow = append(allow, fmt.Sprintf("%s && net ~ [ %s ]", who, strings.Join(ps, ", ")))
		}
		cond := "source = RTS_STATIC"
		if len(allow) == 1 {
			cond += " && !(" + allow[0] + ")"
		} else if len(allow) > 1 {
			cond += " && !((" + strings.Join(allow, ") || (") + "))"
		}
		return sub[1] + "if " + cond + " then reject;\n"
	})
}
