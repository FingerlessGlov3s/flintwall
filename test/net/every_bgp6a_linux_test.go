//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryBGPRouters is the routing share of the read-back debt that needs more than one neighbour (A-2470): a box
// with four FRR routers, two in other ASes (A 64500 and B 64501) and two in the box's own AS (I1 and I2), a session
// per family to each. Every field is set on the peers (or the template they inherit it from, or the instance), and
// the value is read where it acts: on the route a far-side router receives (the rewritten AS path, the honoured
// community, the MED, the next hop, the reflected route and its cluster list), or on the kernel's route the box
// chose between two paths. Each case first reads the same value with the setting at its default, so a case that
// could not fail says so.

const (
	rlAS    = 64512
	rlASA   = 64500
	rlASB   = 64501
	rlBoxID = "192.0.2.1"
)

// rlRouter is one neighbour of the box.
type rlRouter struct {
	name       string
	as         int
	rid        string
	box4, box6 string // the box's addresses on the cable
	far4, far6 string // the router's
	ifc        string // the box's end
	nets       []rlNet
	// aggs are the router's AS_SET aggregates, as the prefix of each family.
	aggs [][2]string
	// bird says the router is a BIRD, which sends what FRR will not: a LOCAL_PREF on an external session and routes with
	// no MED at all (FRR gives every route it originates a MED of 0 and sends a LOCAL_PREF only to its own AS).
	bird bool
	// lo4 and lo6 are a loopback the router announces over OSPF (the box's own AS only, for igp-metric): the next hop of its
	// route for prefix 21, which the box reaches by whichever OSPF route has the lower metric.
	lo4, lo6 string
}

// rlNet is a prefix a router announces, with the attributes its route map sets on it.
type rlNet struct {
	n   int
	set []string
	// out is set by the route map on the session to the box, which FRR applies after its own check of the
	// well-known communities (a route it marked no-export is never sent to an external peer at all).
	out []string
}

func rp4(n int) string { return fmt.Sprintf("198.18.%d.0/24", n) }
func rp6(n int) string { return fmt.Sprintf("2001:db8:ff%02d::/48", n) }
func (f family) rp(n int) string {
	return f.pick(rp4(n), rp6(n))
}

var rlRouters = []rlRouter{
	{name: "A", as: rlASA, rid: "192.0.2.101", box4: "203.0.113.2", box6: "2001:db8:a::2", far4: "203.0.113.1", far6: "2001:db8:a::1", ifc: "wana", aggs: [][2]string{{"198.18.12.0/23", "2001:db8:ff12::/47"}}, nets: []rlNet{
		{2, nil, []string{"community no-export additive"}}, {3, []string{"metric 55"}, nil}, {4, nil, nil}, {5, nil, nil}, {10, nil, nil}, {12, []string{"as-path prepend 64999"}, nil}, {13, []string{"as-path prepend 64998"}, nil},
		{7, []string{"as-path prepend 64500 64500"}, nil}, {8, []string{"metric 200"}, nil}, {9, nil, nil}, {20, []string{"metric 20"}, nil}}},
	{name: "B", as: rlASB, rid: "192.0.2.102", box4: "198.51.100.2", box6: "2001:db8:b::2", far4: "198.51.100.1", far6: "2001:db8:b::1", ifc: "wanb", nets: []rlNet{
		{1, []string{"as-path prepend 64500"}, nil}, {17, []string{"as-path prepend 64500 64502"}, nil}, {7, nil, nil}, {8, []string{"metric 50"}, nil}, {9, nil, nil}, {10, []string{"metric 50"}, nil}, {14, nil, nil}, {15, []string{"metric 50"}, nil}, {20, []string{"metric 0"}, nil}}},
	// A2 is in A's AS with a router id above B's, which makes three paths for prefix 20 that no order ranks (deterministic-med).
	{name: "A2", as: rlASA, rid: "192.0.2.103", box4: "203.0.113.10", box6: "2001:db8:f1::2", far4: "203.0.113.9", far6: "2001:db8:f1::1", ifc: "wana2", nets: []rlNet{{20, []string{"metric 10"}, nil}}},
	{name: "S", as: 64520, rid: "192.0.2.121", box4: "192.0.2.34", box6: "2001:db8:e::2", far4: "192.0.2.33", far6: "2001:db8:e::1", ifc: "wans", bird: true},
	{name: "I1", as: rlAS, rid: "192.0.2.111", box4: "192.0.2.18", box6: "2001:db8:c::2", far4: "192.0.2.17", far6: "2001:db8:c::1", ifc: "wani1", lo4: "192.0.2.201", lo6: "2001:db8:f::1", nets: []rlNet{{6, nil, nil}, {21, []string{"ip next-hop 192.0.2.201", "ipv6 next-hop global 2001:db8:f::1"}, nil}}},
	{name: "I2", as: rlAS, rid: "192.0.2.112", box4: "192.0.2.26", box6: "2001:db8:d::2", far4: "192.0.2.25", far6: "2001:db8:d::1", ifc: "wani2", lo4: "192.0.2.202", lo6: "2001:db8:f::2", nets: []rlNet{{21, []string{"ip next-hop 192.0.2.202", "ipv6 next-hop global 2001:db8:f::2"}, nil}}},
}

func (r rlRouter) conf() string {
	var b strings.Builder
	fmt.Fprintf(&b, "hostname %s\nrouter bgp %d\n bgp router-id %s\n no bgp ebgp-requires-policy\n no bgp network import-check\n no bgp default ipv4-unicast\n", r.name, r.as, r.rid)
	for _, a := range []string{r.box4, r.box6} {
		fmt.Fprintf(&b, " neighbor %s remote-as %d\n neighbor %s timers 3 9\n", a, rlAS, a)
	}
	for _, f := range both {
		fmt.Fprintf(&b, " address-family %s unicast\n", f.pick("ipv4", "ipv6"))
		for _, n := range r.nets {
			fmt.Fprintf(&b, "  network %s route-map N%d\n", f.rp(n.n), n.n)
		}
		for _, g := range r.aggs {
			fmt.Fprintf(&b, "  aggregate-address %s as-set\n", f.pick(g[0], g[1]))
		}
		a := f.pick(r.box4, r.box6)
		fmt.Fprintf(&b, "  neighbor %s activate\n  neighbor %s send-community all\n exit-address-family\n", a, a)
	}
	for _, n := range r.nets {
		fmt.Fprintf(&b, "route-map N%d permit 10\n", n.n)
		for _, s := range n.set {
			fmt.Fprintf(&b, " set %s\n", s)
		}
	}
	// The session's own route map, one per family: a clause for each prefix that has something to set, and the rest through.
	for _, f := range both {
		rm := f.pick("OUT4", "OUT6")
		hasOut := false
		for _, n := range r.nets {
			if len(n.out) == 0 {
				continue
			}
			hasOut = true
			fmt.Fprintf(&b, "%s prefix-list P%d permit %s\n", f.pick("ip", "ipv6"), n.n, f.rp(n.n))
			fmt.Fprintf(&b, "route-map %s permit %d\n match %s address prefix-list P%d\n", rm, n.n*10, f.pick("ip", "ipv6"), n.n)
			for _, s := range n.out {
				fmt.Fprintf(&b, " set %s\n", s)
			}
		}
		if hasOut {
			fmt.Fprintf(&b, "route-map %s permit 999\nrouter bgp %d\n address-family %s unicast\n  neighbor %s route-map %s out\n exit-address-family\n", rm, r.as, f.pick("ipv4", "ipv6"), f.pick(r.box4, r.box6), rm)
		}
	}
	return b.String()
}

// birdConf is the BIRD neighbour's own configuration: a session per family to the box, announcing a route that carries a
// LOCAL_PREF (which only a session that allows it takes in) and one that carries none, and no MED on either.
func (r rlRouter) birdConf() string {
	var b strings.Builder
	fmt.Fprintf(&b, "router id %s;\nprotocol device {}\n", r.rid)
	for _, f := range both {
		fmt.Fprintf(&b, "protocol static s%d { %s; route %s blackhole; route %s blackhole; }\n", f.v, f.pick("ipv4", "ipv6"), f.rp(15), f.rp(16))
	}
	b.WriteString("filter lp { bgp_local_pref = 300; accept; }\n")
	for _, f := range both {
		fmt.Fprintf(&b, "protocol bgp b%d { local %s as %d; neighbor %s as %d; allow bgp_local_pref yes; connect retry time 5; hold time 9; keepalive time 3; %s { import none; export filter lp; }; }\n",
			f.v, f.pick(r.far4, r.far6), r.as, f.pick(r.box4, r.box6), rlAS, f.pick("ipv4", "ipv6"))
	}
	return b.String()
}

// startBIRDPeer runs a BIRD of its own in a namespace, with the configuration given, and gives back its control socket.
func startBIRDPeer(t *testing.T, ns *NS, conf string) string {
	t.Helper()
	// A directory of its own that the bird user can reach: t.TempDir's parent is closed to it.
	dir, err := os.MkdirTemp("", "birdpeer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o777)
	path := filepath.Join(dir, "bird.conf")
	os.WriteFile(path, []byte(conf), 0o644)
	if out, err := exec.Command("/usr/sbin/bird", "-p", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("the BIRD neighbour's configuration is refused: %v\n%s", err, out)
	}
	sock := filepath.Join(dir, "bird.ctl")
	cmd := exec.Command("ip", "netns", "exec", ns.Name, "/usr/sbin/bird", "-c", path, "-s", sock, "-P", filepath.Join(dir, "bird.pid"), "-u", "bird", "-g", "bird")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("starting the BIRD neighbour: %v\n%s", err, out)
	}
	return sock
}

type rlab struct {
	t     *testing.T
	b     *Box
	ns    map[string]*NS
	fr    map[string]*frr
	inst  string
	tmpl  map[string]string // "e" and "i"
	peers map[string]string // router name + family number, "A4"
	// birdSock is the control socket of the BIRD neighbour.
	birdSock string
	// igp is the rows of the OSPF the box and the internal routers run for igp-metric.
	igp []igpRow
}

type igpRow struct{ path, id string }

func newRouterLab(t *testing.T) *rlab {
	requireBIRD(t)
	b := newBox(t, "fw")
	l := &rlab{t: t, b: b, ns: map[string]*NS{}, fr: map[string]*frr{}, tmpl: map[string]string{}, peers: map[string]string{}}
	for _, r := range rlRouters {
		ns := newNS(t, strings.ToLower(r.name))
		veth(t, b.NS, r.ifc, ns, "r0")
		ns.IP("addr", "add", r.far4+"/29", "dev", "r0")
		ns.IP("-6", "addr", "add", r.far6+"/64", "dev", "r0", "nodad")
		l.ns[r.name] = ns
		if r.bird {
			l.birdSock = startBIRDPeer(t, ns, r.birdConf())
			continue
		}
		daemons := map[string]string{"bgpd": r.conf()}
		if r.lo4 != "" {
			ns.IP("addr", "add", r.lo4+"/32", "dev", "lo")
			ns.IP("-6", "addr", "add", r.lo6+"/128", "dev", "lo", "nodad")
			lan := map[string]string{"wani1": "192.0.2.16/29", "wani2": "192.0.2.24/29"}[r.ifc]
			daemons["ospfd"] = fmt.Sprintf("router ospf\n ospf router-id %s\n network %s area 0\n network %s/32 area 0\n", r.rid, lan, r.lo4)
			daemons["ospf6d"] = fmt.Sprintf("interface r0\n ipv6 ospf6 area 0\ninterface lo\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id %s\n", r.rid)
		}
		l.fr[r.name] = startFRR(t, ns, daemons)
	}
	b.Start()
	x := b.Begin()
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	for _, r := range rlRouters {
		x.Add("/ip/address", obj{"address": r.box4 + "/29", "interface": r.ifc})
		x.Add("/ip/address", obj{"address": r.box6 + "/64", "interface": r.ifc})
	}
	l.inst = x.Add("/routing/bgp/instance", obj{"name": "edge", "as": rlAS, "router-id": rlBoxID})
	for _, k := range []string{"e", "i"} {
		l.tmpl[k] = x.Add("/routing/bgp/template", obj{"name": "base-" + k, "instance": l.inst, "in-filter": "all", "guard": false, "guard-special-purpose": false, "redistribute": []string{"bgp"}})
	}
	for _, r := range rlRouters {
		k := "e"
		if r.as == rlAS {
			k = "i"
		}
		for _, f := range both {
			l.peers[r.name+f.name[3:]] = x.Add("/routing/bgp/peer", obj{"name": strings.ToLower(r.name) + f.name[3:], "template": l.tmpl[k], "remote-address": f.pick(r.far4, r.far6), "remote-as": r.as})
		}
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the lab's rows were not applied: %s", r)
	}
	l.up(120 * time.Second)
	return l
}

// established counts the sessions BIRD calls established, and the routers that agree.
func (l *rlab) established() int {
	n := 0
	for _, ln := range strings.Split((&bgpEnv{b: l.b}).birdc("show protocols"), "\n") {
		if strings.Contains(ln, " BGP ") && strings.Contains(ln, "Established") {
			n++
		}
	}
	return n
}

func (l *rlab) up(d time.Duration) bool {
	return poll(d, func() bool {
		if l.established() != 2*len(rlRouters) {
			return false
		}
		for _, r := range rlRouters {
			for _, f := range both {
				if r.bird {
					continue
				}
				if l.neigh(r.name, f, "bgpState") != "Established" {
					return false
				}
			}
		}
		return true
	})
}

// neigh is FRR's field of its neighbour entry for the box.
func (l *rlab) neigh(router string, f family, key string) string {
	r := rlByName(router)
	var m map[string]map[string]any
	if json.Unmarshal([]byte(l.fr[router].vtysh("show bgp neighbors "+f.pick(r.box4, r.box6)+" json")), &m) != nil {
		return ""
	}
	for _, v := range m {
		return jpath(v, key)
	}
	return ""
}

func rlByName(n string) rlRouter {
	for _, r := range rlRouters {
		if r.name == n {
			return r
		}
	}
	panic(n)
}

func (l *rlab) kick() {
	for _, v := range []any{true, nil} {
		x := l.b.Begin()
		for _, id := range l.peers {
			x.Set("/routing/bgp/peer", id, obj{"disabled": v})
		}
		x.Commit()
		time.Sleep(3 * time.Second)
	}
}

// rlPath is the path a router holds for a prefix: its best one, or nil.
func (l *rlab) rlPath(router string, f family, prefix string) map[string]any {
	var out struct {
		Paths []map[string]any `json:"paths"`
	}
	if json.Unmarshal([]byte(l.fr[router].vtysh("show bgp "+f.pick("ipv4", "ipv6")+" unicast "+prefix+" json")), &out) != nil || len(out.Paths) == 0 {
		return nil
	}
	for _, p := range out.Paths {
		if jpath(p, "bestpath", "overall") == "true" {
			return p
		}
	}
	return out.Paths[0]
}

// atRouter reads a field of the route a router holds for the n'th prefix ("absent" when it holds none).
func atRouter(router string, n int, keys ...string) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		p := l.rlPath(router, f, f.rp(n))
		if p == nil {
			return "absent"
		}
		if len(keys) == 0 {
			return "present"
		}
		if v := jpath(p, keys...); v != "" {
			return v
		}
		return "none"
	}
}

// rlPathOrigin is the AS path a router holds for each of the prefixes, as FRR prints it, and the origin AS read on
// its own from the path's segments (the last AS of the last one), or "absent".
func rlPathOrigin(router string, ns ...int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		var parts []string
		for _, n := range ns {
			p := l.rlPath(router, f, f.rp(n))
			if p == nil {
				parts = append(parts, fmt.Sprintf("%d: absent", n))
				continue
			}
			origin := "none"
			if segs, _ := jpathAny(p, "aspath", "segments").([]any); len(segs) > 0 {
				if list, _ := jpathAny(segs[len(segs)-1], "list").([]any); len(list) > 0 {
					origin = show(list[len(list)-1])
				}
			}
			parts = append(parts, fmt.Sprintf("%d: %s, origin %s", n, jpath(p, "aspath", "string"), origin))
		}
		return strings.Join(parts, "; ")
	}
}

// jpathAny is the value at a path of keys, untouched.
func jpathAny(m any, keys ...string) any {
	for _, k := range keys {
		mm, ok := m.(map[string]any)
		if !ok {
			return nil
		}
		m = mm[k]
	}
	return m
}

// nextHop is the first next hop of the route a router holds.
func nextHopAt(router string, n int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		p := l.rlPath(router, f, f.rp(n))
		if p == nil {
			return "absent"
		}
		nh, _ := p["nexthops"].([]any)
		if len(nh) == 0 {
			return "none"
		}
		return jpath(nh[0], "ip")
	}
}

// rlVia is the next hop of the kernel's route the box chose for the n'th prefix.
func rlVia(n int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		out := l.b.NS.IP(f.flag, "route", "show", "proto", "bird", f.rp(n))
		if m := viaRE.FindStringSubmatch(out); m != nil {
			return m[1]
		}
		return "absent"
	}
}

func kernelMetricOf(n int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		out := l.b.NS.IP(f.flag, "route", "show", "proto", "bird", f.rp(n))
		if m := metricRE.FindStringSubmatch(out); m != nil {
			return m[1]
		}
		return "absent"
	}
}

// rlCase is one field set on a scope of the lab's rows and read where it acts.
type rlCase struct {
	field string
	value any
	also  obj
	// scope is the peers it is set on: "all", "ebgp" (A and B) or "ibgp" (I1 and I2). Instance cases name "instance".
	scope string
	base  obj
	// baseBack is what base goes back to, nil unsets it.
	baseBack obj
	// peerBase is set on the peers the scope names, whatever the case's own object is.
	peerBase obj
	// instBase is set on the instance for the case.
	instBase obj
	read     func(l *rlab, f family) string
	// want is what read gives with the setting made, and want6 IPv6's when it differs.
	want, want6 string
	// arrange is run before each read round, to set up what the read needs (the order two routes arrived in).
	arrange func(l *rlab)
	// onlyPeer and onlyTemplate say the case is run on one of them.
	onlyPeer, onlyTemplate bool
	v6only                 bool
	// prep and unprep set up and take down what the case needs around it (the OSPF that gives two next hops different metrics).
	prep, unprep func(l *rlab)
	// kernelOf is the prefix whose kernel route the case reads: with the setting at its default it must be on the
	// interface of BIRD's own best route, or the kernel, not the setting, is what the read sees (A-3147).
	kernelOf int
}

// explainBGP is BIRD's account of the n'th prefix and of the routes to the internal routers' loopbacks (the next hops
// of prefix 21), with the OSPF neighbours, for a failed read.
func explainBGP(n int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		e := &bgpEnv{b: l.b}
		lo := f.pick("192.0.2.201/32", "2001:db8:f::1/128") + " " + f.pick("192.0.2.202/32", "2001:db8:f::2/128")
		out := e.birdc("show route for " + f.rp(n) + " all")
		for _, p := range strings.Fields(lo) {
			out += "\n" + e.birdc("show route for "+p+" all")
		}
		// What BIRD hands the main table's kernel protocol for the prefix, and what it says it exported there.
		kp := f.pick("kernel4_254", "kernel6_254")
		out += "\nexport " + kp + ":\n" + e.birdc("show route for "+f.rp(n)+" export "+kp) + "\nexported " + kp + ":\n" + e.birdc("show route for "+f.rp(n)+" exported "+kp)
		k, _ := l.b.NS.Try("ip", f.flag, "route", "show", "proto", "bird")
		lg, _ := l.b.NS.Try("sh", "-c", "grep -F -- '"+kp+"' /var/log/messages | grep -F -e '"+strings.TrimSuffix(f.rp(n), "/24")+"' -e Netlink -e Scanning | tail -n 30")
		return out + "\n" + e.birdc("show ospf neighbors") + "\nkernel:\n" + k + "\nlog:\n" + lg
	}
}

func (c rlCase) instance() bool { return c.scope == "instance" }

func (c rlCase) wantFor(f family) string {
	if f.v == 6 && c.want6 != "" {
		return c.want6
	}
	return c.want
}

// rowsOf are the ids a pass sets, for a case's scope.
func (l *rlab) rowsOf(pass string, c rlCase) (string, []string) {
	switch pass {
	case "instance":
		return "/routing/bgp/instance", []string{l.inst}
	case "template":
		var ids []string
		for _, k := range []string{"e", "i"} {
			if c.scope == "ebgp" && k == "i" || c.scope == "ibgp" && k == "e" {
				continue
			}
			ids = append(ids, l.tmpl[k])
		}
		return "/routing/bgp/template", ids
	}
	var ids []string
	for _, r := range rlRouters {
		if c.scope == "ebgp" && r.as == rlAS || c.scope == "ibgp" && r.as != rlAS {
			continue
		}
		for _, f := range both {
			ids = append(ids, l.peers[r.name+f.name[3:]])
		}
	}
	return "/routing/bgp/peer", ids
}

func (l *rlab) setRows(path string, ids []string, o obj) {
	x := l.b.Begin()
	for _, id := range ids {
		x.Set(path, id, o)
	}
	if r := x.Commit(); r.Status != "applied" {
		l.t.Errorf("setting %v on %s: %s", o, path, r)
	}
}

func (l *rlab) diag() string {
	return (&bgpEnv{b: l.b}).birdc("show protocols")
}

func (l *rlab) runCase(c rlCase, pass string) {
	t := l.t
	path, ids := l.rowsOf(pass, c)
	if !l.up(90 * time.Second) {
		t.Logf("%s: the sessions are not all established before the case; restarting them", c.field)
		l.kick()
		if !l.up(150 * time.Second) {
			t.Fatalf("%s: the sessions are not all established before the case:\n%s", c.field, l.diag())
		}
	}
	if c.prep != nil {
		c.prep(l)
		if c.unprep != nil {
			defer c.unprep(l)
		}
	}
	fams := both
	if c.v6only {
		fams = []family{ipv6}
	}
	// A value is read once it has stopped changing: after sessions restart, routes arrive one session at a time.
	stable := func(f family) string {
		last := ""
		for i := 0; i < 12; i++ {
			v := c.read(l, f)
			if i > 0 && v == last {
				return v
			}
			last = v
			time.Sleep(4 * time.Second)
		}
		return last
	}
	// What it reads before the bases are set, which it goes back to.
	plain := map[string]string{}
	if len(c.base)+len(c.peerBase)+len(c.instBase) > 0 {
		time.Sleep(5 * time.Second)
		for _, f := range fams {
			plain[f.name] = stable(f)
		}
	}
	if len(c.base) > 0 {
		l.setRows(path, ids, c.base)
		l.up(90 * time.Second)
	}
	if len(c.peerBase) > 0 {
		_, pids := l.rowsOf("peer", rlCase{scope: "ibgp"})
		l.setRows("/routing/bgp/peer", pids, c.peerBase)
		l.up(90 * time.Second)
	}
	if len(c.instBase) > 0 {
		l.setRows("/routing/bgp/instance", []string{l.inst}, c.instBase)
		l.up(90 * time.Second)
	}
	arrange := func() {
		if c.arrange != nil {
			c.arrange(l)
		}
	}
	arrange()
	defs := map[string]string{}
	// The routes take a moment after the sessions come up.
	time.Sleep(5 * time.Second)
	for _, f := range fams {
		defs[f.name] = stable(f)
		if c.kernelOf > 0 {
			// The kernel's route is read; BIRD's own choice is what it should be. A kernel behind BIRD is BIRD's kernel
			// protocol's fault, not the setting's (A-3147): say so, with how long the kernel takes to catch up.
			if best := birdBestDev(l, f, f.rp(c.kernelOf)); defs[f.name] != best {
				ex, start := explainBGP(c.kernelOf)(l, f), time.Now()
				followed := poll(60*time.Second, func() bool { return c.read(l, f) == best })
				t.Errorf("%s %s on %s: the kernel's route for prefix %d is on %s, but BIRD's best is on %s (the kernel followed: %v, after %s)\n%s",
					c.field, f.name, path, c.kernelOf, defs[f.name], best, followed, time.Since(start).Round(100*time.Millisecond), ex)
			}
		}
		if defs[f.name] == c.wantFor(f) {
			t.Errorf("%s %s on %s: reads %q with the setting at its default, so this case can't fail", c.field, f.name, path, defs[f.name])
		}
	}
	x := l.b.Begin()
	for _, id := range ids {
		x.Set(path, id, obj{c.field: c.value})
		if c.also != nil {
			x.Set(path, id, c.also)
		}
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Errorf("%s=%v on %s: %s", c.field, c.value, path, r)
	}
	l.up(90 * time.Second)
	arrange()
	got := map[string]string{}
	ok := poll(120*time.Second, func() bool {
		ok := true
		for _, f := range fams {
			got[f.name] = c.read(l, f)
			ok = ok && got[f.name] == c.wantFor(f)
		}
		return ok
	})
	if !ok {
		t.Errorf("%s=%v on %s: the daemons show %v, not %q (defaults %v)\n%s", c.field, c.value, path, got, c.want, defs, l.diag())
	} else {
		seenRL[path+" "+c.field] = true
		t.Logf("%s=%v on %s: read %v, with the setting at its default %v", c.field, c.value, path, got, defs)
	}
	back := obj{c.field: nil}
	for k := range c.also {
		back[k] = nil
	}
	l.setRows(path, ids, back)
	if len(c.base) > 0 {
		bb := obj{}
		for k := range c.base {
			bb[k] = nil
		}
		for k, v := range c.baseBack {
			bb[k] = v
		}
		l.setRows(path, ids, bb)
	}
	if len(c.instBase) > 0 {
		bb := obj{}
		for k := range c.instBase {
			bb[k] = nil
		}
		l.setRows("/routing/bgp/instance", []string{l.inst}, bb)
	}
	if len(c.peerBase) > 0 {
		_, pids := l.rowsOf("peer", rlCase{scope: "ibgp"})
		bb := obj{}
		for k := range c.peerBase {
			bb[k] = nil
		}
		l.setRows("/routing/bgp/peer", pids, bb)
	}
	l.up(90 * time.Second)
	arrange()
	if len(plain) == 0 {
		plain = defs
	}
	if !poll(90*time.Second, func() bool {
		for _, f := range fams {
			if c.read(l, f) != plain[f.name] {
				return false
			}
		}
		return true
	}) {
		t.Errorf("%s on %s: after it was put back the daemons did not return to %v\n%s", c.field, path, defs, l.diag())
		if c.kernelOf > 0 {
			for _, f := range fams {
				t.Logf("%s %s, read %q:\n%s", c.field, f.name, c.read(l, f), explainBGP(c.kernelOf)(l, f))
			}
		}
		l.kick()
	}
}

var seenRL = map[string]bool{}

// withdraw and announce at a router, which makes its route the newer one.
func rlReannounce(router string, n int) func(*rlab) {
	return func(l *rlab) {
		for _, f := range both {
			af := f.pick("ipv4", "ipv6")
			l.fr[router].vtyshAll("configure terminal", "router bgp "+fmt.Sprint(rlByName(router).as), "address-family "+af+" unicast", "no network "+f.rp(n))
		}
		time.Sleep(3 * time.Second)
		for _, f := range both {
			af := f.pick("ipv4", "ipv6")
			l.fr[router].vtyshAll("configure terminal", "router bgp "+fmt.Sprint(rlByName(router).as), "address-family "+af+" unicast", "network "+f.rp(n)+" route-map N"+fmt.Sprint(n))
		}
		time.Sleep(3 * time.Second)
	}
}

// rlOrder has the routers withdraw their route for a prefix and announce it again in the order given, a few seconds apart,
// which is the order the box learns the paths in.
func rlOrder(n int, order ...string) func(*rlab) {
	return func(l *rlab) {
		for _, r := range order {
			for _, f := range both {
				l.fr[r].vtyshAll("configure terminal", "router bgp "+fmt.Sprint(rlByName(r).as), "address-family "+f.pick("ipv4", "ipv6")+" unicast", "no network "+f.rp(n))
			}
		}
		time.Sleep(4 * time.Second)
		for _, r := range order {
			for _, f := range both {
				l.fr[r].vtyshAll("configure terminal", "router bgp "+fmt.Sprint(rlByName(r).as), "address-family "+f.pick("ipv4", "ipv6")+" unicast", "network "+f.rp(n)+" route-map N"+fmt.Sprint(n))
			}
			time.Sleep(4 * time.Second)
		}
	}
}

var devRE = regexp.MustCompile(`dev (\S+)`)

// rlDev is the interface of the kernel's route the box chose for the n'th prefix.
func rlDev(n int) func(*rlab, family) string {
	return func(l *rlab, f family) string {
		out := l.b.NS.IP(f.flag, "route", "show", "proto", "bird", f.rp(n))
		if m := devRE.FindStringSubmatch(out); m != nil {
			return m[1]
		}
		return "absent"
	}
}

// igpOn runs OSPF between the box and the two internal routers, the link to I1 dear (100) and the one to I2 cheap (10),
// so the routers' loopbacks, which are the next hops of their routes for prefix 21, are reached at different metrics.
func igpOn(l *rlab) {
	x := l.b.Begin()
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "igp" + v, "version": v, "router-id": rlBoxID})
		area := x.Add("/routing/ospf/area", obj{"name": "igpa" + v, "instance": inst, "area-id": "0"})
		l.igp = append(l.igp, igpRow{"/routing/ospf/instance", inst}, igpRow{"/routing/ospf/area", area})
		l.igp = append(l.igp, igpRow{"/routing/ospf/interface", x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"wani1"}, "cost": 100})})
		l.igp = append(l.igp, igpRow{"/routing/ospf/interface", x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"wani2"}, "cost": 10})})
	}
	if r := x.Commit(); r.Status != "applied" {
		l.t.Fatalf("the OSPF rows were not applied: %s", r)
	}
	// What BIRD's kernel protocols do with each route goes to the system log, for explainBGP.
	for _, kp := range []string{"kernel4_254", "kernel6_254"} {
		(&bgpEnv{b: l.b}).birdc("debug " + kp + " { routes, packets }")
	}
	if !poll(150*time.Second, func() bool {
		return strings.Count((&bgpEnv{b: l.b}).birdc("show ospf neighbors"), "Full/") >= 4
	}) {
		l.t.Fatalf("OSPF did not come up with the internal routers: %s", (&bgpEnv{b: l.b}).birdc("show ospf neighbors"))
	}
}

func igpOff(l *rlab) {
	x := l.b.Begin()
	for i := len(l.igp) - 1; i >= 0; i-- {
		x.Del(l.igp[i].path, l.igp[i].id)
	}
	x.Commit()
	l.igp = nil
	time.Sleep(5 * time.Second)
}

func rlCases() []rlCase {
	return []rlCase{
		// Three paths for prefix 20: A (AS 64500, MED 20, router id .101), B (AS 64501, router id .102) and A2 (AS 64500,
		// MED 10, router id .103). A beats B (router id), B beats A2 (router id), A2 beats A (MED, same AS): no order ranks
		// them, so what the box picks is the last one to arrive to beat the one before it, A2 after A, B, A2 and A after A2,
		// B, A. Deterministic MED picks B in the best of each AS's group first, whatever the order.
		{field: "deterministic-med", value: true, scope: "instance", arrange: rlOrder(20, "A", "B", "A2"), read: rlVia(20), want: "198.51.100.1", want6: "2001:db8:b::1"},
		{field: "deterministic-med", value: true, scope: "instance", arrange: rlOrder(20, "A2", "B", "A"), read: rlVia(20), want: "198.51.100.1", want6: "2001:db8:b::1"},
		// Two internal paths for prefix 21 with next hops that OSPF reaches at 20 (I2) and 110 (I1) in IPv4 and the same in
		// IPv6; with the metric not compared, I1's router id (lower) wins.
		{field: "igp-metric", value: false, scope: "instance", prep: igpOn, unprep: igpOff, read: rlDev(21), want: "wani1", kernelOf: 21},
		// Routes that came from B through A's own AS in their paths: A sees them only when the box puts its own AS in
		// the place of A's, where A's stood (A-2663). Route 1 has A's AS as its origin, which becomes the box's; route 17
		// has it in the middle, and its origin stays 64502. A path with the box's AS moved to the front instead reads
		// "64512 64512 64501" and "64512 64512 64501 64502", and the origin of route 1 would be 64501.
		{field: "as-override", value: true, scope: "ebgp", read: rlPathOrigin("A", 1, 17),
			want: "1: 64512 64501 64512, origin 64512; 17: 64512 64501 64512 64502, origin 64502"},
		// A route A marked no-export is not passed to B, unless the box ignores the community.
		{field: "interpret-communities", value: false, scope: "all", read: atRouter("B", 2), want: "present"},
		{field: "allow-med", value: true, scope: "ebgp", read: atRouter("B", 3, "metric"), want: "55"},
		// The BIRD neighbour S sends a route with no MED, which loses to B's of 50 (a MED of 0 is better) unless the default
		// MED the box gives it is 100, and a route with a LOCAL_PREF of 300 that the box ignores unless it allows it.
		{field: "default-med", value: 100, scope: "ebgp", instBase: obj{"med-metric": true}, read: rlVia(15), want: "198.51.100.1", want6: "2001:db8:b::1"},
		{field: "allow-local-pref", value: true, scope: "ebgp", read: func(l *rlab, f family) string { return (&bgpEnv{b: l.b}).routeAttrOf(f, f.rp(16), "bgp_local_pref") }, want: "300"},
		// allow-as-sets, link-local-next-hop-format and the long-lived stale times are not here: they are read by
		// TestEveryBGP6AllowASSets, TestEveryBGP6LinkLocal and TestEveryBGP6LongLived (BGP-ASSET-1, BGP-LLNH-1, BGP-LLSTALE-1).
		{field: "next-hop-self", value: "yes", scope: "ibgp", read: nextHopAt("I1", 5), want: "192.0.2.18", want6: "2001:db8:c::2"},
		{field: "next-hop-keep", value: "yes", scope: "ebgp", read: nextHopAt("B", 5), want: "203.0.113.1", want6: "2001:db8:a::1"},
		{field: "route-reflector-client", value: true, scope: "ibgp", read: atRouter("I2", 6), want: "present"},
		{field: "cluster-id", value: "192.0.2.77", scope: "ibgp", base: obj{"route-reflector-client": true}, read: atRouter("I2", 6, "clusterList", "list"), want: `["192.0.2.77"]`},
		{field: "cluster-id", value: "192.0.2.78", scope: "instance", read: atRouter("I2", 6, "clusterList", "list"), want: `["192.0.2.78"]`, peerBase: obj{"route-reflector-client": true}},
		{field: "distance-internal", value: 90, scope: "instance", read: kernelMetricOf(6), want: "90006"},
		{field: "ignore-as-path-len", value: true, scope: "instance", read: rlVia(7), want: "203.0.113.1", want6: "2001:db8:a::1"},
		{field: "med-metric", value: true, scope: "instance", read: rlVia(8), want: "198.51.100.1", want6: "2001:db8:b::1"},
		{field: "prefer-older", value: true, scope: "instance", arrange: rlReannounce("A", 9), read: rlVia(9), want: "198.51.100.1", want6: "2001:db8:b::1"},
	}
}

func (c rlCase) passes() []string {
	if c.instance() {
		return []string{"instance"}
	}
	return []string{"peer", "template"}
}

func TestEveryBGPRouters(t *testing.T) {
	l := newRouterLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	// What the lab itself shows: each router holds the routes the others announce, IPv4 and IPv6.
	for _, f := range both {
		if got := atRouter("I1", 5)(l, f); got != "present" {
			t.Errorf("%s: I1 holds %q for A's route, so the lab does not pass routes on", f.name, got)
		}
	}
	for _, pass := range []string{"peer", "template", "instance"} {
		pass := pass
		t.Run(pass, func(t *testing.T) {
			l.t = t
			l.b.t, l.b.NS.t = t, t
			for _, c := range rlCases() {
				found := false
				for _, p := range c.passes() {
					found = found || p == pass
				}
				path, _ := l.rowsOf(pass, c)
				if !found || reg.Object(path).Field(c.field) == nil || !devOnly(c.field) {
					continue
				}
				l.runCase(c, pass)
			}
		})
	}
	if os.Getenv("FW_ES_ONLY") == "" {
		for _, p := range []string{"/routing/bgp/peer", "/routing/bgp/template", "/routing/bgp/instance"} {
			for _, c := range rlCases() {
				if rlCovers(reg, p, c) && !seenRL[p+" "+c.field] {
					t.Errorf("%s %s was not read back", p, c.field)
				}
			}
		}
	}
}

func rlCovers(reg *schema.Registry, path string, c rlCase) bool {
	o := reg.Object(path)
	if o == nil || o.Field(c.field) == nil {
		return false
	}
	if c.instance() {
		return path == "/routing/bgp/instance"
	}
	return path == "/routing/bgp/peer" || path == "/routing/bgp/template"
}

func init() {
	reg, err := all.Registry()
	if err != nil {
		panic(err)
	}
	for _, p := range []string{"/routing/bgp/peer", "/routing/bgp/template", "/routing/bgp/instance"} {
		for _, c := range rlCases() {
			if rlCovers(reg, p, c) {
				coveredBy(map[string]string{p + " " + c.field: "set and read back in TestEveryBGPRouters, where it acts: on the route a neighbour in another AS (or in the box's own) receives, or the kernel's route the box chose between two paths, IPv4 and IPv6, with the default read first"})
			}
		}
	}
}

// TestExploreBGPRouters prints what the daemons say while a case is being worked out (FW_ES_EXPLORE, commands
// separated by semicolons: bird:<cmd>, <router>:<vtysh cmd>, box:<shell>, set:<path>:<id key>:<json>).
func TestExploreBGPRouters(t *testing.T) {
	if os.Getenv("FW_ES_EXPLORE") == "" {
		t.Skip("exploring only")
	}
	l := newRouterLab(t)
	for _, c := range strings.Split(os.Getenv("FW_ES_EXPLORE"), ";") {
		name, cmd, _ := strings.Cut(c, ":")
		switch {
		case name == "bird":
			t.Logf("=== %s\n%s", c, (&bgpEnv{b: l.b}).birdc(cmd))
		case name == "box":
			out, _ := l.b.NS.Try("sh", "-c", cmd)
			t.Logf("=== %s\n%s", c, out)
		case name == "peers":
			// peers:<field>=<json>: set on the peers of A and B.
			k, v, _ := strings.Cut(cmd, "=")
			var val any
			json.Unmarshal([]byte(v), &val)
			l.setRows("/routing/bgp/peer", l.rowsOfEBGP(), obj{k: val})
			time.Sleep(20 * time.Second)
		case name == "kick":
			l.kick()
			l.up(90 * time.Second)
			time.Sleep(5 * time.Second)
		case name == "sleep":
			time.Sleep(10 * time.Second)
		case l.fr[name] != nil:
			t.Logf("=== %s\n%s", c, l.fr[name].vtysh(cmd))
		}
	}
}

func (l *rlab) rowsOfEBGP() []string {
	_, ids := l.rowsOf("peer", rlCase{scope: "ebgp"})
	return ids
}

var birdCodes = regexp.MustCompile(`(?m)^\d{4}[- ]`)

var birdBestOn = regexp.MustCompile(`(?m)^\s*\S*\s+unicast \[[^\]]*\] \*[^\n]*\n\s*via \S+ on (\S+)`)

// birdBestDev is the interface of the route BIRD itself calls best (the starred one) for a prefix, or "absent": what
// the kernel's route should be, for a failed read to say whether the kernel or BIRD is behind (A-3147).
func birdBestDev(l *rlab, f family, prefix string) string {
	out := birdCodes.ReplaceAllString((&bgpEnv{b: l.b}).birdc("show route for "+prefix), "")
	if m := birdBestOn.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "absent"
}
