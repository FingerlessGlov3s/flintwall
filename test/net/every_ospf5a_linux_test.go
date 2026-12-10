//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryOSPFAreas is the routing share of the read-back debt that needs a second area (A-2470): the box is an area
// border router with area 0 to one FRR router (A) and area 1 to another (B), OSPFv2 and OSPFv3 side by side. The area
// row's fields and the interface fields that need the two areas or a point-to-point link are set, and read where they
// act: BIRD's own account of the neighbour on the area's interface, and the routes each FRR router installs in its
// kernel (the summary, the default, the stub network, the external route as translated). Each case reads the same
// value with the setting at its default first.

const (
	// Prefixes in area 1 behind B, and in area 0 behind A, each with a version 2 and a version 3 form.
	// (FRR announces a loopback's address as a host route, so the area 1 prefix the summary hides is the /32.)
	oaIn1v4, oaIn1v6 = "198.51.100.1/32", "2001:db8:51::/64"
	oaIn0v4, oaIn0v6 = "198.51.100.129/32", "2001:db8:5a::/64"
	// The external routes B redistributes into an NSSA area.
	oaExtAv4, oaExtAv6 = "203.0.113.64/27", "2001:db8:60::/64"
	oaExtBv4, oaExtBv6 = "203.0.113.96/27", "2001:db8:60:1::/64"
)

type oaLab struct {
	*ospfEnv
	fb         *frr
	nbA, nbB   *NS
	area1      map[string]string
	ifc1       map[string]string // the row of lan1, in area 1
	extraAddrs bool
	extraID    string
}

func newOSPFAreaLab(t *testing.T) *oaLab {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	na, nb := newNS(t, "na"), newNS(t, "nb")
	veth(t, b.NS, "lan0", na, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	na.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	na.IP("-6", "addr", "add", "2001:db8:41::2/64", "dev", "n0", "nodad")
	na.IP("addr", "add", "198.51.100.129/25", "dev", "lo")
	na.IP("-6", "addr", "add", "2001:db8:5a::1/64", "dev", "lo", "nodad")
	nb.IP("addr", "add", "192.0.2.81/28", "dev", "n1")
	nb.IP("-6", "addr", "add", "2001:db8:42::2/64", "dev", "n1", "nodad")
	nb.IP("addr", "add", "198.51.100.1/25", "dev", "lo")
	nb.IP("-6", "addr", "add", "2001:db8:51::1/64", "dev", "lo", "nodad")
	// The routes B redistributes into an NSSA area, kernel routes on a dummy interface.
	nb.IP("link", "add", "dm0", "type", "dummy")
	nb.IP("link", "set", "dm0", "up")
	na.IP("link", "add", "dm1", "type", "dummy")
	na.IP("link", "set", "dm1", "up")
	for _, r := range []string{oaExtAv4, oaExtBv4} {
		nb.IP("route", "add", r, "dev", "dm0")
	}
	for _, r := range []string{oaExtAv6, oaExtBv6} {
		nb.IP("-6", "route", "add", r, "dev", "dm0")
	}
	fa := startFRR(t, na, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n network 198.51.100.128/25 area 0\n",
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\ninterface lo\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n",
	})
	fb := startFRR(t, nb, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.81\n network 192.0.2.80/28 area 1\n network 198.51.100.0/25 area 1\n",
		"ospf6d": "interface n1\n ipv6 ospf6 area 1\ninterface lo\n ipv6 ospf6 area 1\nrouter ospf6\n ospf6 router-id 192.0.2.81\n",
	})
	b.Start()
	e := &ospfEnv{t: t, b: b, fr: fa, inst: map[string]string{}, area: map[string]string{}, ifc: map[string]string{}, passive: map[string]string{}, key: map[string]string{}}
	l := &oaLab{ospfEnv: e, fb: fb, nbA: na, nbB: nb, area1: map[string]string{}, ifc1: map[string]string{}}
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.82/28", "interface": "lan1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:42::1/64", "interface": "lan1"})
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	for _, v := range []string{"2", "3"} {
		e.inst[v] = x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		e.area[v] = x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": e.inst[v], "area-id": "0"})
		l.area1[v] = x.Add("/routing/ospf/area", obj{"name": "ar" + v, "instance": e.inst[v], "area-id": "1"})
		e.ifc[v] = x.Add("/routing/ospf/interface", obj{"area": e.area[v], "interfaces": []string{"lan0"}})
		l.ifc1[v] = x.Add("/routing/ospf/interface", obj{"area": l.area1[v], "interfaces": []string{"lan1"}})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the lab's rows were not applied: %s", r)
	}
	if !l.up(150 * time.Second) {
		t.Fatalf("no full adjacency in both areas: %s", l.diag())
	}
	return l
}

func (l *oaLab) diag() string {
	return l.birdc("show ospf neighbors") + l.birdc("show ospf")
}

// nbrState is the state BIRD shows for the neighbour on an interface ("none" when there is none).
func nbrState(iface string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		for _, ln := range strings.Split(e.section("show ospf neighbors", v), "\n") {
			f := strings.Fields(ln)
			if len(f) >= 5 && f[4] == iface {
				s, _, _ := strings.Cut(f[2], "/")
				return s
			}
		}
		return "none"
	}
}

func (l *oaLab) up(d time.Duration) bool {
	return poll(d, func() bool {
		for _, v := range []string{"2", "3"} {
			if nbrState("lan0")(l.ospfEnv, v) != "Full" || nbrState("lan1")(l.ospfEnv, v) != "Full" {
				return false
			}
		}
		return true
	})
}

// kroute is how a FRR router's kernel holds a prefix: its metric, or "absent".
func (l *oaLab) routeAt(ns *NS, v, prefix string) string {
	flag := "-4"
	if v == "3" {
		flag = "-6"
	}
	if prefix == "default" {
		prefix = map[string]string{"2": "0.0.0.0/0", "3": "::/0"}[v]
	}
	out := ns.IP(flag, "route", "show", "exact", prefix)
	if strings.TrimSpace(out) == "" {
		return "absent"
	}
	if m := metricRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "present"
}

func (l *oaLab) at(nb string, p4, p6 string, metric bool) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		ns := l.nbA
		if nb == "B" {
			ns = l.nbB
		}
		r := l.routeAt(ns, v, map[string]string{"2": p4, "3": p6}[v])
		if r != "absent" && !metric {
			return "present"
		}
		return r
	}
}

func (l *oaLab) frrBoth(fr *frr, v4, v6 []string) {
	if len(v4) > 0 {
		fr.vtyshAll(append([]string{"configure terminal", "router ospf"}, v4...)...)
	}
	if len(v6) > 0 {
		fr.vtyshAll(append([]string{"configure terminal", "router ospf6"}, v6...)...)
	}
}

// oaCase is one field set on the row of area 1 (or an interface row) and read where it acts.
type oaCase struct {
	field string
	path  string
	value any
	also  obj
	// base is set on the same row first (and unset after), and prep/unprep change the neighbours around the case.
	base         obj
	prep, unprep func(l *oaLab)
	read         func(l *oaLab) func(*ospfEnv, string) string
	want         string
	// row picks the row: "area1", "ifc1" (lan1 in area 1) or "ifc0".
	row string
	// v2only and v3only limit the case to one version.
	v2only, v3only bool
	// restore is what the field goes back to when it is not unset.
	restore any
	// noReturn says a copy of an LSA stays in the router's database after the setting is put back, until it ages out,
	// so only the adjacencies are waited for.
	noReturn bool
}

func (l *oaLab) rowID(c oaCase, v string) string {
	switch c.row {
	case "ifc1":
		return l.ifc1[v]
	case "ifc0":
		return l.ifc[v]
	}
	return l.area1[v]
}

func (l *oaLab) stubArea(kind string, on bool) func(*oaLab) {
	return func(l *oaLab) {
		pre := ""
		if !on {
			pre = "no "
		}
		l.frrBoth(l.fb, []string{pre + "area 1 " + kind}, []string{pre + "area 1 " + kind})
	}
}

var lsaMetricRE = regexp.MustCompile(`Metric: +([0-9]+)`)

// lsaAt is the metric in an LSA the box originated, as router A or B holds it in its own database: the first one the
// version 2 command shows (its argument selects it), or the version 3 one with the prefix in it. "absent" when there is none.
func (l *oaLab) lsaAt(router, cmd4, cmd6, prefix6 string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		fr := l.fr
		if router == "B" {
			fr = l.fb
		}
		if v == "2" {
			for _, blk := range strings.Split(fr.vtysh(cmd4), "LS age:") {
				if !strings.Contains(blk, "Advertising Router: 192.0.2.66") || strings.HasPrefix(strings.TrimSpace(blk), "3600") {
					continue
				}
				if m := lsaMetricRE.FindStringSubmatch(blk); m != nil {
					return m[1]
				}
			}
			return "absent"
		}
		for _, blk := range strings.Split(fr.vtysh(cmd6), "Age:") {
			if !strings.HasPrefix(strings.TrimSpace(blk), "3600") && strings.Contains(blk, "Advertising Router: 192.0.2.66") && strings.Contains(blk, "Prefix: "+prefix6+"\n") {
				if m := lsaMetricRE.FindStringSubmatch(blk); m != nil {
					return m[1]
				}
			}
		}
		return "absent"
	}
}

// areaFlag is what BIRD shows of the area 1 block of its own account: stub, nssa or normal.
func areaFlag(e *ospfEnv, v string) string {
	in := false
	flag := "normal"
	for _, ln := range strings.Split(e.section("show ospf", v), "\n") {
		f := strings.Fields(ln)
		switch {
		case len(f) >= 2 && f[0] == "Area:":
			in = f[1] == "0.0.0.1"
		case in && len(f) == 2 && f[0] == "Stub:" && f[1] == "Yes":
			flag = "stub"
		case in && len(f) == 2 && f[0] == "NSSA:" && f[1] == "Yes":
			flag = "nssa"
		}
	}
	return flag
}

func (l *oaLab) nssaOn(on bool) func(*oaLab) {
	return func(l *oaLab) {
		pre := ""
		if !on {
			pre = "no "
		}
		l.frrBoth(l.fb, []string{pre + "area 1 nssa", pre + "redistribute kernel"}, []string{pre + "area 1 nssa", pre + "redistribute kernel"})
	}
}

func oaCases() []oaCase {
	const ar = "/routing/ospf/area"
	var l0 *oaLab
	_ = l0
	stub := func(l *oaLab) { l.stubArea("stub", true)(l) }
	nostub := func(l *oaLab) { l.stubArea("stub", false)(l) }
	nssa := func(l *oaLab) { l.nssaOn(true)(l) }
	nonssa := func(l *oaLab) { l.nssaOn(false)(l) }
	nbr := func(l *oaLab) func(*ospfEnv, string) string { return nbrState("lan1") }
	atB := func(p4, p6 string, metric bool) func(*oaLab) func(*ospfEnv, string) string {
		return func(l *oaLab) func(*ospfEnv, string) string { return l.at("B", p4, p6, metric) }
	}
	atA := func(p4, p6 string, metric bool) func(*oaLab) func(*ospfEnv, string) string {
		return func(l *oaLab) func(*ospfEnv, string) string { return l.at("A", p4, p6, metric) }
	}
	flag := func(*oaLab) func(*ospfEnv, string) string { return areaFlag }
	return append([]oaCase{
		{field: "type", path: ar, value: "stub", prep: stub, unprep: nostub, read: flag, want: "stub"},
		{field: "type", path: ar, value: "nssa", prep: nssa, unprep: nonssa, read: flag, want: "nssa"},
		{field: "disabled", path: ar, value: true, read: nbr, want: "none"},
		// B holds A's area 0 prefix as an inter-area route, unless the stub area gets only a default.
		{field: "no-summaries", path: ar, value: true, base: obj{"type": "stub"}, prep: stub, unprep: nostub, read: atB(oaIn0v4, oaIn0v6, false), want: "absent"},
		// The default route B gets into a stub area has the area's default cost plus the cost of the link to the box.
		{field: "default-cost", path: ar, value: 300, base: obj{"type": "stub"}, prep: stub, unprep: nostub, read: func(l *oaLab) func(*ospfEnv, string) string {
			return l.lsaAt("B", "show ip ospf database summary 0.0.0.0", "show ipv6 ospf6 database inter-prefix detail", "::/0")
		}, want: "300"},
		// An NSSA area gets no default route unless the border router is told to send one.
		{field: "default-nssa", path: ar, value: true, base: obj{"type": "nssa"}, prep: nssa, unprep: nonssa, read: atB("default", "default", false), want: "present"},
		{field: "default-cost2", path: ar, value: 777, also: obj{"default-nssa": true}, base: obj{"type": "nssa"}, prep: nssa, unprep: nonssa, read: func(l *oaLab) func(*ospfEnv, string) string {
			return l.lsaAt("B", "show ip ospf database nssa-external", "show ipv6 ospf6 database type-7 detail", "::")
		}, want: "777", noReturn: true},
		// B's two external routes in the NSSA area reach A as one summary.
		{field: "external-ranges", path: ar, value: []string{"203.0.113.64/26"}, v2only: true, base: obj{"type": "nssa"}, prep: nssa, unprep: nonssa, read: atA("203.0.113.64/26", "", false), want: "present"},
		{field: "external-ranges", path: ar, value: []string{"2001:db8:60::/48"}, v3only: true, base: obj{"type": "nssa"}, prep: nssa, unprep: nonssa, read: atA("", "2001:db8:60::/48", false), want: "present"},
		{field: "ranges", path: ar, value: []string{"198.51.100.0/24"}, v2only: true, read: atA("198.51.100.0/24", "", false), want: "present"},
		{field: "ranges", path: ar, value: []string{"2001:db8:51::/48"}, v3only: true, read: atA("", "2001:db8:51::/48", false), want: "present"},
		{field: "ranges", path: ar, value: []string{"198.51.100.0/24 hidden"}, v2only: true, read: atA(oaIn1v4, "", false), want: "absent"},
		{field: "ranges", path: ar, value: []string{"2001:db8:51::/48 hidden"}, v3only: true, read: atA("", oaIn1v6, false), want: "absent"},
		{field: "stubnets", path: ar, value: []string{"203.0.113.128/28"}, v2only: true, read: atA("203.0.113.128/28", "", false), want: "present"},
		{field: "stubnets", path: ar, value: []string{"2001:db8:61::/64"}, v3only: true, read: atA("", "2001:db8:61::/64", false), want: "present"},
	}, append(oaCases2(), oaCases3()...)...)
}

var seenOA = map[string]bool{}

func TestEveryOSPFAreas(t *testing.T) {
	l := newOSPFAreaLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range oaCases() {
		if reg.Object(c.path).Field(c.field) == nil {
			t.Fatalf("%s has no %s", c.path, c.field)
		}
		if !devOnly(c.field) {
			continue
		}
		vs := []string{"2", "3"}
		if c.v2only {
			vs = []string{"2"}
		}
		if c.v3only {
			vs = []string{"3"}
		}
		if !l.up(150 * time.Second) {
			t.Fatalf("%s: no full adjacency in both areas before the case: %s", c.field, l.diag())
		}
		set := func(o obj) {
			x := l.b.Begin()
			for _, v := range vs {
				x.Set(c.path, l.rowID(c, v), o)
			}
			if r := x.Commit(); r.Status != "applied" {
				t.Errorf("%s: setting %v: %s", c.field, o, r)
			}
		}
		read := c.read(l)
		// What it reads before the neighbour and the base are touched, which it goes back to.
		plain := map[string]string{}
		for _, v := range vs {
			plain[v] = read(l.ospfEnv, v)
		}
		if c.prep != nil {
			c.prep(l)
		}
		if len(c.base) > 0 {
			set(c.base)
			l.up(90 * time.Second)
		}
		time.Sleep(6 * time.Second)
		defs := map[string]string{}
		for _, v := range vs {
			defs[v] = read(l.ospfEnv, v)
			if defs[v] == c.want {
				t.Errorf("%s v%s: reads %q with the setting at its default, so this case can't fail", c.field, v, defs[v])
			}
		}
		o := obj{c.field: c.value}
		for k, val := range c.also {
			o[k] = val
		}
		set(o)
		got := map[string]string{}
		if !poll(120*time.Second, func() bool {
			ok := true
			for _, v := range vs {
				got[v] = read(l.ospfEnv, v)
				ok = ok && got[v] == c.want
			}
			return ok
		}) {
			t.Errorf("%s=%v on %s: the daemons show %v, not %q\n%s", c.field, c.value, c.path, got, c.want, l.diag())
		} else {
			seenOA[c.path+" "+c.field] = true
		}
		back := obj{c.field: c.restore}
		for k := range c.also {
			back[k] = nil
		}
		for k := range c.base {
			back[k] = nil
		}
		set(back)
		if c.unprep != nil {
			c.unprep(l)
		}
		if !poll(120*time.Second, func() bool {
			for _, v := range vs {
				if !c.noReturn && read(l.ospfEnv, v) != plain[v] {
					return false
				}
			}
			return l.up(1 * time.Second)
		}) {
			t.Errorf("%s: after it was put back the daemons did not return to %v\n%s", c.field, defs, l.diag())
		}
	}
	if devOnly("vlink-neighbor-id") {
		if !l.up(150 * time.Second) {
			t.Fatalf("vlink: no full adjacency in both areas before the case: %s", l.diag())
		}
		l.testVlink(t)
	}
	if os.Getenv("FW_ES_ONLY") == "" {
		for _, k := range []string{"/routing/ospf/interface vlink-neighbor-id", "/routing/ospf/interface vlink-transit-area"} {
			if !seenOA[k] {
				t.Errorf("%s was not read back", k)
			}
		}
		for _, c := range oaCases() {
			if !seenOA[c.path+" "+c.field] {
				t.Errorf("%s %s was not read back", c.path, c.field)
			}
		}
	}
	_ = fmt.Sprint
}

func init() {
	for _, f := range []string{"vlink-neighbor-id", "vlink-transit-area"} {
		coveredBy(map[string]string{"/routing/ospf/interface " + f: "set and read back in TestEveryOSPFAreas: a virtual link row to a neighbour id nobody has leaves BIRD with no neighbour on a virtual link (the control), the right id has it Full, and BIRD calls the area the row names a transit area; OSPFv2 only, as the router on the other end is FRR and its ospf6d has no virtual links"})
	}
	for _, c := range oaCases() {
		coveredBy(map[string]string{c.path + " " + c.field: "set and read back in TestEveryOSPFAreas, a border router with two areas and a FRR router in each: BIRD's neighbour state on the area's interface, and the routes the FRR routers install, on OSPFv2 (IPv4) and OSPFv3 (IPv6) unless it is one version's alone"})
	}
}

// TestExploreOSPFAreas prints what the two daemons say, while a case is being worked out (FW_ES_OAEXPLORE set).
func TestExploreOSPFAreas(t *testing.T) {
	if os.Getenv("FW_ES_OAEXPLORE") == "" {
		t.Skip("exploring only")
	}
	l := newOSPFAreaLab(t)
	show := func(title, s string) { t.Logf("=== %s\n%s", title, s) }
	for _, c := range strings.Split(os.Getenv("FW_ES_OAEXPLORE"), ";") {
		switch {
		case strings.HasPrefix(c, "set:"):
			// set:<area1|ifc0|ifc1|area0>:<field>=<json>
			row, kv, _ := strings.Cut(strings.TrimPrefix(c, "set:"), ":")
			only := ""
			row, only, _ = strings.Cut(row, "@")
			path, ids := "/routing/ospf/interface", l.ifc
			switch row {
			case "area1":
				path, ids = "/routing/ospf/area", l.area1
			case "area0":
				path, ids = "/routing/ospf/area", l.area
			case "ifc1":
				ids = l.ifc1
			}
			x := l.b.Begin()
			for v, id := range ids {
				if only != "" && only != v {
					continue
				}
				for _, pair := range strings.Split(kv, "&") {
					k, val, _ := strings.Cut(pair, "=")
					var jv any
					json.Unmarshal([]byte(val), &jv)
					x.Set(path, id, obj{k: jv})
				}
			}
			show(c, fmt.Sprint(x.Commit().Status))
			time.Sleep(20 * time.Second)
		case strings.HasPrefix(c, "fa:") || strings.HasPrefix(c, "fb:"):
			// fa:<ospfd command>|<ospf6d command>... runs vtysh commands on A or B, split by |
			fr := l.fr
			if c[1] == 'b' {
				fr = l.fb
			}
			cmds := append([]string{"configure terminal"}, strings.Split(c[3:], "|")...)
			show(c, fr.vtyshAll(cmds...))
			time.Sleep(15 * time.Second)
		case c == "ext":
			l.manyExternals(true)(l)
		case strings.HasPrefix(c, "flap"):
			v := "2"
			if strings.HasSuffix(c, "3") {
				v = "3"
			}
			show(c, l.flapAndCapture(v, 40))
		case c == "cap":
			out, _ := l.nbA.Try("timeout", "26", "tcpdump", "-nn", "-l", "-Q", "in", "-i", "n0", "ip proto 89")
			show(c, out)
		case strings.HasPrefix(c, "bird:"):
			show(c, l.birdc(strings.TrimPrefix(c, "bird:")))
		case strings.HasPrefix(c, "a:"):
			show(c, l.fr.vtysh(strings.TrimPrefix(c, "a:")))
		case strings.HasPrefix(c, "b:"):
			show(c, l.fb.vtysh(strings.TrimPrefix(c, "b:")))
		case strings.HasPrefix(c, "ssa:"):
			out, _ := l.nbA.Try("sh", "-c", strings.TrimPrefix(c, "ssa:"))
			show(c, out)
		case strings.HasPrefix(c, "ssb:"):
			out, _ := l.nbB.Try("sh", "-c", strings.TrimPrefix(c, "ssb:"))
			show(c, out)
		case strings.HasPrefix(c, "box:"):
			out, _ := l.b.NS.Try("sh", "-c", strings.TrimPrefix(c, "box:"))
			show(c, out)
		}
	}
}
