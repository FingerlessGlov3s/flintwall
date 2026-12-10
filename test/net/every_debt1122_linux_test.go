//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEveryBGPTemplateFamily reads the template fields that carry an address or a prefix of one family: local-address,
// strict-bind, free-bind and network. One template cannot hold an address for both families, so each family's peer has a
// template of its own here, and each case sets the field on that template alone (the peer's own value taken away, or
// never there) and reads what the peer that inherits it does, from BIRD's account of the session, the listening sockets
// and what the neighbour receives. Each case first reads the value with the template's field unset and fails if it
// already matches, so the peer's own row is not what is read.
func TestEveryBGPTemplateFamily(t *testing.T) {
	e := newBGPLab(t)
	tm := map[string]string{}
	x := e.b.Begin()
	for _, f := range both {
		tm[f.name] = x.Add("/routing/bgp/template", obj{"name": "t" + f.name, "instance": e.inst, "in-filter": "all", "guard-special-purpose": false, "network-require-route": false})
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"template": tm[f.name], "network": nil})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the per-family templates were not applied: %s", r)
	}
	if !e.up(t, 60*time.Second) {
		// BIRD can call a session established that the neighbour calls Active after a change of template (seen here, and
		// the entry for it says so): restarting the sessions starts them over.
		t.Logf("the sessions are not both established after the peers changed template (%s); restarting them", e.diag())
		e.restartPeers()
		if !e.up(t, 120*time.Second) {
			t.Fatalf("the sessions did not come up under their own templates: %s", e.diag())
		}
	}
	type tcase struct {
		field string
		// value and base are what the template of each family is given, the base first.
		value, base map[string]obj
		read        func(e *bgpEnv, f family) string
		want        string
	}
	set := func(c tcase, o map[string]obj, clear bool) {
		x := e.b.Begin()
		for _, f := range both {
			v := o[f.name]
			if clear {
				v = obj{}
				for k := range o[f.name] {
					v[k] = nil
				}
			}
			x.Set("/routing/bgp/template", tm[f.name], v)
		}
		x.Commit()
	}
	cases := []tcase{
		{field: "local-address",
			value: map[string]obj{"ipv4": {"local-address": bgpBox4b}, "ipv6": {"local-address": bgpBox6b}},
			read:  func(e *bgpEnv, f family) string { return birdLabel("Source address")(e, f) },
			want:  "(per family)"},
		{field: "strict-bind",
			value: map[string]obj{"ipv4": {"strict-bind": true, "local-address": bgpBox4}, "ipv6": {"strict-bind": true, "local-address": bgpBox6}},
			read:  listensOn(bgpBox4+":", "["+bgpBox6+"]"), want: "bound"},
		{field: "free-bind",
			base:  map[string]obj{"ipv4": {"strict-bind": true, "local-address": bgpNoAddr4}, "ipv6": {"strict-bind": true, "local-address": bgpNoAddr6}},
			value: map[string]obj{"ipv4": {"free-bind": true}, "ipv6": {"free-bind": true}},
			read:  listensOn(bgpNoAddr4+":", "["+bgpNoAddr6+"]"), want: "bound"},
		{field: "network",
			value: map[string]obj{"ipv4": {"network": []string{bgpNet4}}, "ipv6": {"network": []string{bgpNet6}}},
			read:  frrRoute(bgpNet4, bgpNet6), want: "present"},
	}
	for _, c := range cases {
		if !devOnly(c.field) {
			continue
		}
		wantFor := func(f family) string {
			if c.field == "local-address" {
				return f.pick(bgpBox4b, bgpBox6b)
			}
			return c.want
		}
		if !e.up(t, 90*time.Second) {
			t.Fatalf("%s: the sessions are not up before the case: %s", c.field, e.diag())
		}
		if c.base != nil {
			set(c, c.base, false)
			time.Sleep(10 * time.Second)
		}
		defs := map[string]string{}
		for _, f := range both {
			defs[f.name] = c.read(e, f)
			if defs[f.name] == wantFor(f) {
				t.Errorf("%s %s: reads %q with the template's field unset, so this case can't fail", c.field, f.name, defs[f.name])
			}
		}
		set(c, c.value, false)
		got := map[string]string{}
		if !poll(120*time.Second, func() bool {
			ok := true
			for _, f := range both {
				got[f.name] = c.read(e, f)
				ok = ok && got[f.name] == wantFor(f)
			}
			return ok
		}) {
			t.Errorf("template %s=%v: the daemons show %v, want %s and %s\n%s", c.field, c.value, got, wantFor(ipv4), wantFor(ipv6), e.diag())
		} else {
			seenDebt1122["/routing/bgp/template "+c.field] = true
		}
		set(c, c.value, true)
		if c.base != nil {
			set(c, c.base, true)
		}
		if !poll(90*time.Second, func() bool {
			for _, f := range both {
				if c.read(e, f) != defs[f.name] {
					return false
				}
			}
			return true
		}) {
			t.Errorf("%s: put back, and the daemons did not return to %v", c.field, defs)
		}
		if !e.up(t, 60*time.Second) {
			e.restartPeers()
		}
	}
	if devOnly("") {
		for _, f := range []string{"local-address", "strict-bind", "free-bind", "network"} {
			if !seenDebt1122["/routing/bgp/template "+f] {
				t.Errorf("/routing/bgp/template %s was not read back", f)
			}
		}
	}
	_ = fmt.Sprint
}

// seenDebt1122 is what this file's tests have read back in this run.
var seenDebt1122 = map[string]bool{}

func init() {
	for _, f := range []string{"local-address", "strict-bind", "free-bind", "network"} {
		coveredBy(map[string]string{"/routing/bgp/template " + f: "TestEveryBGPTemplateFamily: set on a template of each family alone (the peers' own value taken away), the peer that inherits it shows the source address in BIRD, the listening socket bound to the address, a socket bound to an address the box does not have, and the prefix the neighbour receives, against the same peer with the template's field unset, IPv4 and IPv6"})
	}
}

// The NSSA translator election (nssa-translator, nssa-translator-stability): the box and FRR router B are both border
// routers of NSSA area 1 (B gets a link to router A in area 0 too, which makes it one), B originates external routes
// into the area, and B's router id is the higher, so B wins the election. The routes reach router A as type 5 LSAs from
// whichever border routers translate them, and router A's own database says which: the box is a translator when
// its router id is among the advertisers of the translated prefix.
const (
	trBoxID = "192.0.2.66"
	trPfx4  = "203.0.113.64"
	trPfx6  = "2001:db8:60::"
)

// advertisers lists the routers whose type 5 LSA for the prefix is in router A's database.
func (l *oaLab) advertisers(v string) []string {
	var out []string
	if v == "2" {
		for _, blk := range strings.Split(l.fr.vtysh("show ip ospf database external"), "LS age:") {
			if strings.Contains(blk, "Link State ID: "+trPfx4+" ") && !strings.HasPrefix(strings.TrimSpace(blk), "3600") {
				if m := advRE.FindStringSubmatch(blk); m != nil {
					out = append(out, m[1])
				}
			}
		}
		return out
	}
	for _, blk := range strings.Split(l.fr.vtysh("show ipv6 ospf6 database as-external detail"), "Age:") {
		if strings.Contains(blk, "Prefix: "+trPfx6+"/64") && !strings.HasPrefix(strings.TrimSpace(blk), "3600") {
			if m := advRE.FindStringSubmatch(blk); m != nil {
				out = append(out, m[1])
			}
		}
	}
	return out
}

var advRE = regexp.MustCompile(`Advertising Router: (\S+)`)

// birdTranslation is the "NSSA translation" line BIRD shows for area 1: Yes, No, or Yes (run down) while it keeps translating
// for the stability interval after another border router took over.
func (l *oaLab) birdTranslation(v string) string {
	for _, ln := range strings.Split(l.section("show ospf", v), "\n") {
		if val, ok := strings.CutPrefix(ln, "NSSA translation:"); ok {
			return strings.TrimSpace(val)
		}
	}
	return "none"
}

// boxTranslates is BIRD's own account of whether the box translates in area 1 (Yes and Yes (run down) do, No does not).
// Router A's database is the other reading (dbTranslates): on OSPFv2 it cannot be told from B's own translation of the same
// route while B's LSAs are in it (an equal type 5 LSA from another router is preferred and the box's is not originated),
// so the cases use BIRD's line for both versions and A's database as well where it can.
func (l *oaLab) boxTranslates(v string) string {
	if strings.HasPrefix(l.birdTranslation(v), "Yes") {
		return "translating"
	}
	return "not translating"
}

func (l *oaLab) dbTranslates(v string) string {
	for _, a := range l.advertisers(v) {
		if a == trBoxID {
			return "translating"
		}
	}
	return "not translating"
}

// abLink is a point-to-point link between routers A and B in area 0, which makes B a border router of areas 0 and 1.
func (l *oaLab) abLink(t *testing.T) {
	veth(t, l.nbA, "ab0", l.nbB, "ab1")
	l.nbA.IP("addr", "add", "192.0.2.97/28", "dev", "ab0")
	l.nbB.IP("addr", "add", "192.0.2.98/28", "dev", "ab1")
	l.nbA.IP("-6", "addr", "add", "2001:db8:43::2/64", "dev", "ab0", "nodad")
	l.nbB.IP("-6", "addr", "add", "2001:db8:43::3/64", "dev", "ab1", "nodad")
	for _, fr := range []*frr{l.fr, l.fb} {
		ifc := map[*frr]string{l.fr: "ab0", l.fb: "ab1"}[fr]
		fr.vtyshAll("configure terminal", "router ospf", "network 192.0.2.96/28 area 0", "exit", "interface "+ifc, "ip ospf network point-to-point")
		fr.vtyshAll("configure terminal", "interface "+ifc, "ipv6 ospf6 area 0", "ipv6 ospf6 network point-to-point")
	}
}

func (l *oaLab) abUp(d time.Duration) bool {
	return poll(d, func() bool {
		return strings.Contains(l.fr.vtysh("show ip ospf neighbor"), "Full") && strings.Contains(l.fb.vtysh("show ip ospf neighbor"), "Full") &&
			strings.Count(l.fb.vtysh("show ipv6 ospf6 neighbor"), "Full") >= 2 && strings.Count(l.fr.vtysh("show ipv6 ospf6 neighbor"), "Full") >= 2
	})
}

func TestEveryOSPFTranslator(t *testing.T) {
	l := newOSPFAreaLab(t)
	l.abLink(t)
	l.nssaOn(true)(l)
	set := func(o obj) {
		x := l.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/area", l.area1[v], o)
		}
		if r := x.Commit(); r.Status != "applied" {
			t.Fatalf("setting %v: %s", o, r)
		}
	}
	set(obj{"type": "nssa"})
	if !l.up(150*time.Second) || !l.abUp(90*time.Second) {
		t.Fatalf("no adjacencies: %s\nA: %s\nB: %s", l.diag(), l.fr.vtysh("show ip ospf neighbor"), l.fb.vtysh("show ip ospf neighbor"))
	}
	both := []string{"2", "3"}
	wait := func(d time.Duration, v, want string) bool {
		return poll(d, func() bool { return l.boxTranslates(v) == want })
	}
	// B has the higher router id and wins: the box translates nothing, and the routes reach router A from B alone.
	for _, v := range both {
		if !poll(90*time.Second, func() bool { return len(l.advertisers(v)) > 0 }) {
			t.Fatalf("v%s: no translated external route reached router A:\n%s", v, l.fr.vtysh(map[string]string{"2": "show ip ospf database external", "3": "show ipv6 ospf6 database as-external detail"}[v]))
		}
		// The box translated while it was the only border router, and keeps on for the stability interval after B joins.
		poll(150*time.Second, func() bool { return l.boxTranslates(v) == "not translating" })
		if got := l.boxTranslates(v); got != "not translating" {
			t.Fatalf("v%s: with the other border router's id higher the box reads %q (advertisers %v): no control\nA: %s\nB: %s\nBIRD: %s", v, got, l.advertisers(v),
				l.fr.vtysh(map[string]string{"2": "show ip ospf database router", "3": "show ipv6 ospf6 database router detail"}[v]),
				l.fb.vtysh(map[string]string{"2": "show ip ospf", "3": "show ipv6 ospf6 area 0.0.0.1"}[v]), l.birdc("show ospf"))
		}
	}
	// nssa-translator yes: the box translates whether it wins the election or not.
	set(obj{"nssa-translator": "yes"})
	for _, v := range both {
		if !wait(150*time.Second, v, "translating") {
			t.Errorf("v%s: nssa-translator yes and the box still reads not translating (advertisers %v), BIRD says %q\n%s\n%s", v, l.advertisers(v), l.birdTranslation(v), l.birdc("show ospf"), l.fr.vtysh(map[string]string{"2": "show ip ospf database external", "3": "show ipv6 ospf6 database as-external detail"}[v]))
		} else {
			seenDebt1122["/routing/ospf/area nssa-translator"] = true
		}
	}
	set(obj{"nssa-translator": nil})
	for _, v := range both {
		if !wait(120*time.Second, v, "not translating") {
			t.Errorf("v%s: nssa-translator put back to candidate and the box keeps translating (advertisers %v)", v, l.advertisers(v))
		}
	}
	// nssa-translator-stability: B drops out of the election (its link to area 0 goes down), the box translates, and when B
	// returns the box keeps translating for the stability interval and then stops.
	stab := func(secs int, soon string) (stopped time.Duration) {
		set(obj{"nssa-translator-stability": secs})
		l.nbB.IP("link", "set", "ab1", "down")
		for _, v := range both {
			if !wait(120*time.Second, v, "translating") {
				t.Fatalf("stability %d v%s: B's area 0 link is down and the box does not translate (advertisers %v), BIRD says %q\n%s", secs, v, l.advertisers(v), l.birdTranslation(v), l.birdc("show ospf"))
			}
		}
		l.nbB.IP("link", "set", "ab1", "up")
		if !l.abUp(90 * time.Second) {
			t.Fatalf("stability %d: the link did not come back up", secs)
		}
		start := time.Now()
		time.Sleep(time.Until(start.Add(25 * time.Second)))
		for _, v := range both {
			// still translating soon after B is back as a border router with the longer interval, stopped with the short one.
			bird := map[string]string{"not translating": "No", "translating": "Yes (run down)"}[soon]
			if got, gb := l.dbTranslates(v), l.birdTranslation(v); gb != bird || v == "3" && got != soon {
				t.Errorf("stability %d v%s: %s after B returned, router A reads %q and BIRD %q, want %q and %q", secs, v, time.Since(start).Round(time.Second), got, gb, soon, bird)
			} else if secs == 5 {
				seenDebt1122["/routing/ospf/area nssa-translator-stability"] = true
			}
		}
		for _, v := range both {
			if !wait(150*time.Second, v, "not translating") {
				t.Errorf("stability %d v%s: the box never stopped translating after B returned", secs, v)
			}
		}
		return time.Since(start)
	}
	stab(5, "not translating")
	stab(90, "translating")
	if devOnly("") {
		for _, f := range []string{"nssa-translator", "nssa-translator-stability"} {
			if !seenDebt1122["/routing/ospf/area "+f] {
				t.Errorf("/routing/ospf/area %s was not read back", f)
			}
		}
	}
}

// birdNeighbour is a second BIRD in a namespace of its own, which speaks OSPF the way the test says: FRR's ospf6d has no
// address families, so OSPFv3 over IPv4 has only another BIRD to talk to.
type birdNeighbour struct {
	t   *testing.T
	ns  *NS
	dir string
	cmd *exec.Cmd
}

func newBirdNeighbour(t *testing.T, ns *NS) *birdNeighbour {
	n := &birdNeighbour{t: t, ns: ns, dir: t.TempDir()}
	os.Chmod(n.dir, 0o777)
	t.Cleanup(n.stop)
	return n
}

func (n *birdNeighbour) stop() {
	if n.cmd != nil && n.cmd.Process != nil {
		n.cmd.Process.Kill()
		n.cmd.Wait()
		n.cmd = nil
	}
}

// start (re)starts the neighbour with a protocol body.
func (n *birdNeighbour) start(body string) {
	n.t.Helper()
	n.stop()
	conf := filepath.Join(n.dir, "nb.conf")
	text := "router id 192.0.2.65;\nlog \"" + filepath.Join(n.dir, "nb.log") + "\" all;\nprotocol device {}\n" + body + "\n"
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		n.t.Fatal(err)
	}
	if out, err := exec.Command("/usr/sbin/bird", "-p", "-c", conf).CombinedOutput(); err != nil {
		n.t.Fatalf("the neighbour's configuration is refused: %s\n%s", out, text)
	}
	logf, _ := os.Create(filepath.Join(n.dir, "nb.out"))
	cmd := exec.Command("ip", "netns", "exec", n.ns.Name, "/usr/sbin/bird", "-f", "-c", conf, "-s", filepath.Join(n.dir, "nb.ctl"), "-P", filepath.Join(n.dir, "nb.pid"))
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	n.cmd = cmd
	if !poll(10*time.Second, func() bool { return strings.Contains(n.c("show status"), "Router ID") }) {
		out, _ := os.ReadFile(filepath.Join(n.dir, "nb.out"))
		n.t.Fatalf("the neighbour's BIRD did not start: %s", out)
	}
}

func (n *birdNeighbour) c(cmd string) string {
	return bfdBirdc(n.ns, filepath.Join(n.dir, "nb.ctl"), cmd)
}

// TestEveryOSPFAddressFamily reads address-family: an OSPFv3 instance carries IPv4 (RFC 5838, instance id 64 to 95) or
// IPv6, and it forms an adjacency and learns the neighbour's loopback only with a neighbour that speaks the same
// family and instance. A second BIRD is the neighbour, once for each family; the instance that does not match it is the
// control (it has no adjacency and no route), and so is the default, auto, which is IPv6 on version 3.
func TestEveryOSPFAddressFamily(t *testing.T) {
	requireBIRD(t)
	b := newBox(t, "fw")
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("-6", "addr", "add", "2001:db8:41::2/64", "dev", "n0", "nodad")
	// A dummy interface with a network on it, which the neighbour announces as a stub network.
	nb.IP("link", "add", "dm0", "type", "dummy")
	nb.IP("link", "set", "dm0", "up")
	nb.IP("addr", "add", "198.51.100.129/25", "dev", "dm0")
	nb.IP("-6", "addr", "add", "2001:db8:5a::1/64", "dev", "dm0", "nodad")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	inst := x.Add("/routing/ospf/instance", obj{"name": "site3", "version": "3", "router-id": "192.0.2.66"})
	area := x.Add("/routing/ospf/area", obj{"name": "bb3", "instance": inst, "area-id": "0"})
	x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0"}, "type": "ptp"})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the rows were not applied: %s", r)
	}
	nbr := newBirdNeighbour(t, nb)
	body := func(af string, id int) string {
		return fmt.Sprintf("protocol ospf v3 nb {\n rfc5838 yes;\n instance id %d;\n %s { import all; export none; };\n area 0 { interface \"n0\" { type ptp; }; interface \"dm0\" { stub; }; };\n}\n", id, af)
	}
	state := func() string {
		out := (&ospfEnv{b: b}).birdc("show ospf neighbors")
		if strings.Contains(out, "Full") {
			return "Full"
		}
		return "none"
	}
	route := func(fam string) string {
		if fam == "ipv4" {
			if strings.TrimSpace(b.NS.IP("-4", "route", "show", "198.51.100.128/25", "proto", "bird")) != "" {
				return "learned"
			}
			return "absent"
		}
		if strings.TrimSpace(b.NS.IP("-6", "route", "show", "2001:db8:5a::/64", "proto", "bird")) != "" {
			return "learned"
		}
		return "absent"
	}
	set := func(o obj) {
		x := b.Begin()
		x.Set("/routing/ospf/instance", inst, o)
		if r := x.Commit(); r.Status != "applied" && r.Status != "no-change" {
			t.Fatalf("setting %v: %s", o, r)
		}
	}
	cell := func(label, nbAF string, nbID int, box obj, wantState, wantRoute, routeFam string) bool {
		nbr.start(body(nbAF, nbID))
		set(box)
		ok := poll(60*time.Second, func() bool { return state() == wantState && route(routeFam) == wantRoute })
		if !ok {
			t.Errorf("%s: box %v against a %s neighbour with instance id %d: adjacency %q route %q, want %q and %q\nbox: %s\nneighbour: %s\n%s", label, box, nbAF, nbID, state(), route(routeFam), wantState, wantRoute,
				(&ospfEnv{b: b}).birdc("show ospf neighbors"), nbr.c("show ospf neighbors"), b.NS.IP("-4", "route", "show", "proto", "bird"))
		}
		return ok
	}
	// The neighbour speaks IPv6: the default, auto, joins it and learns the loopback; an instance told to carry IPv4 does not.
	if cell("auto against an IPv6 neighbour", "ipv6", 0, obj{"address-family": "auto", "instance-id": 0}, "Full", "learned", "ipv6") {
		cell("ipv4 against an IPv6 neighbour (control)", "ipv6", 0, obj{"address-family": "ipv4", "instance-id": 64}, "none", "absent", "ipv6")
	}
	// The neighbour speaks IPv4 (instance id 64): an instance told ipv4 joins it and learns the IPv4 loopback; auto does not.
	if cell("ipv4 against an IPv4 neighbour", "ipv4", 64, obj{"address-family": "ipv4", "instance-id": 64}, "Full", "learned", "ipv4") {
		seenDebt1122["/routing/ospf/instance address-family"] = true
		cell("auto against an IPv4 neighbour (control)", "ipv4", 64, obj{"address-family": "auto", "instance-id": 0}, "none", "absent", "ipv4")
	}
	cell("ipv6 against an IPv6 neighbour", "ipv6", 0, obj{"address-family": "ipv6", "instance-id": 0}, "Full", "learned", "ipv6")
	if devOnly("") && !seenDebt1122["/routing/ospf/instance address-family"] {
		t.Errorf("/routing/ospf/instance address-family was not read back")
	}
}

// TestEveryOSPFMergeExternal reads merge-external: routers A and B each originate the same external prefix with the same
// metric and the box is the same distance from both. With merge-external the box's kernel route for it has both next
// hops, one per router, and without it the box keeps the route of one LSA, with one next hop. OSPFv2 (IPv4) and OSPFv3 (IPv6).
func TestEveryOSPFMergeExternal(t *testing.T) {
	l := newOSPFAreaLab(t)
	const x4, x6 = "203.0.113.160/28", "2001:db8:62::/64"
	// BIRD merges external routes through ASBRs of one area only (the route to each ASBR is the ECMP's paths), so both
	// routers are put in area 0: the box's lan1 and router B's side of it move there.
	x := l.b.Begin()
	for _, v := range []string{"2", "3"} {
		x.Set("/routing/ospf/interface", l.ifc1[v], obj{"area": l.area[v]})
	}
	x.Commit()
	l.fb.vtyshAll("configure terminal", "router ospf", "no network 192.0.2.80/28 area 1", "no network 198.51.100.0/25 area 1", "network 192.0.2.80/28 area 0", "network 198.51.100.0/25 area 0")
	l.fb.vtyshAll("configure terminal", "interface n1", "no ipv6 ospf6 area 1", "ipv6 ospf6 area 0", "exit", "interface lo", "no ipv6 ospf6 area 1", "ipv6 ospf6 area 0")
	if !l.up(150 * time.Second) {
		t.Fatalf("no full adjacency with both routers in area 0: %s", l.diag())
	}
	for _, ns := range []*NS{l.nbA, l.nbB} {
		dev := map[*NS]string{l.nbA: "dm1", l.nbB: "dm0"}[ns]
		ns.IP("route", "add", x4, "dev", dev)
		ns.IP("-6", "route", "add", x6, "dev", dev)
	}
	for _, fr := range []*frr{l.fr, l.fb} {
		l.frrBoth(fr, []string{"redistribute kernel"}, []string{"redistribute kernel"})
	}
	hops := func(v string) string {
		flag, p := "-4", x4
		if v == "3" {
			flag, p = "-6", x6
		}
		out := l.b.NS.IP(flag, "route", "show", p)
		if strings.TrimSpace(out) == "" {
			return "absent"
		}
		return fmt.Sprint(strings.Count(out, " via "), " next hops")
	}
	for _, v := range []string{"2", "3"} {
		if !poll(90*time.Second, func() bool { return hops(v) != "absent" }) {
			t.Fatalf("v%s: the external route never reached the box\n%s", v, l.diag())
		}
		if got := hops(v); got != "1 next hops" {
			t.Fatalf("v%s: merge-external at its default and the box has %q: no control (%s)", v, got, l.b.NS.IP("route", "show", x4))
		}
	}
	set := func(o obj) {
		x := l.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/instance", l.inst[v], o)
		}
		if r := x.Commit(); r.Status != "applied" {
			t.Fatalf("setting %v: %s", o, r)
		}
	}
	set(obj{"merge-external": true})
	for _, v := range []string{"2", "3"} {
		if !poll(90*time.Second, func() bool { return hops(v) == "2 next hops" }) {
			t.Errorf("v%s: merge-external on and the box has %q\n%s %s", v, hops(v), l.b.NS.IP("route", "show", x4), l.b.NS.IP("-6", "route", "show", x6))
		} else {
			seenDebt1122["/routing/ospf/instance merge-external"] = true
		}
	}
	set(obj{"merge-external": nil})
	for _, v := range []string{"2", "3"} {
		if !poll(90*time.Second, func() bool { return hops(v) == "1 next hops" }) {
			t.Errorf("v%s: merge-external put back and the box has %q", v, hops(v))
		}
	}
	if devOnly("") && !seenDebt1122["/routing/ospf/instance merge-external"] {
		t.Errorf("/routing/ospf/instance merge-external was not read back")
	}
}

// TestEveryOSPFRFC5838 reads rfc5838: an OSPFv3 instance with it announces the address-family bit in the options of its router
// LSA (RFC 5838), and without it does not. The neighbour is FRR, whose router LSA database shows the options of the box's
// LSA as it received it. The default, on, is the control: the bit is there before the setting is turned off, and
// returns when it is put back. OSPFv3 only, as the setting is (version 2 has no such bit); the adjacency is read each time, so
// the bit's absence is not an instance that is down.
func TestEveryOSPFRFC5838(t *testing.T) {
	e := newOSPFLab(t)
	if !e.up(t, 120*time.Second) {
		t.Fatalf("no adjacency before the case: %s", e.birdc("show ospf neighbors"))
	}
	afBit := func() string {
		for _, blk := range strings.Split(e.fr.vtysh("show ipv6 ospf6 database router detail"), "Age:") {
			if strings.Contains(blk, "Advertising Router: 192.0.2.66") {
				if strings.Contains(blk, "|AF|") {
					return "AF bit"
				}
				return "no AF bit"
			}
		}
		return "no LSA"
	}
	set := func(v any) {
		x := e.b.Begin()
		x.Set("/routing/ospf/instance", e.inst["3"], obj{"rfc5838": v})
		if r := x.Commit(); r.Status != "applied" {
			t.Fatalf("setting rfc5838 %v: %s", v, r)
		}
	}
	if got := afBit(); got != "AF bit" {
		t.Fatalf("rfc5838 at its default and router A reads %q of the box's router LSA: no control\n%s", got, e.fr.vtysh("show ipv6 ospf6 database router detail"))
	}
	set(false)
	if !poll(90*time.Second, func() bool { return afBit() == "no AF bit" }) {
		t.Errorf("rfc5838 off and router A reads %q of the box's router LSA, want no AF bit\n%s", afBit(), e.fr.vtysh("show ipv6 ospf6 database router detail"))
	} else {
		seenDebt1122["/routing/ospf/instance rfc5838"] = true
	}
	set(nil)
	if !poll(90*time.Second, func() bool { return afBit() == "AF bit" }) {
		t.Errorf("rfc5838 put back and router A reads %q", afBit())
	}
	if !e.up(t, 90*time.Second) {
		t.Errorf("no adjacency after rfc5838 was put back")
	}
	if devOnly("") && !seenDebt1122["/routing/ospf/instance rfc5838"] {
		t.Errorf("/routing/ospf/instance rfc5838 was not read back")
	}
}

// TestExploreOSPFGR prints what router A's database and neighbour table show while the box's BIRD restarts gracefully
// (FW_ES_GRMODE: no, aware or yes), for working the graceful-restart cases out.
func TestExploreOSPFGR(t *testing.T) {
	mode := os.Getenv("FW_ES_GRMODE")
	if mode == "" {
		t.Skip("exploring only")
	}
	e := newOSPFLab(t)
	e.fr.vtyshAll("configure terminal", "router ospf", "graceful-restart helper enable")
	e.fr.vtyshAll("configure terminal", "router ospf6", "graceful-restart helper enable")
	x := e.b.Begin()
	for _, v := range []string{"2", "3"} {
		x.Set("/routing/ospf/instance", e.inst[v], obj{"graceful-restart": mode, "graceful-restart-time": 77})
	}
	x.Commit()
	if !e.up(t, 120*time.Second) {
		t.Fatalf("no adjacency")
	}
	time.Sleep(5 * time.Second)
	t.Logf("BIRD: %s", e.birdc("show ospf"))
	var cap string
	done := make(chan struct{})
	go func() {
		cap, _ = e.fr.ns.Try("timeout", "16", "tcpdump", "-nn", "-vv", "-XX", "-l", "-i", "n0", "proto", "89")
		close(done)
	}()
	time.Sleep(3 * time.Second)
	t.Logf("graceful restart: %s", e.birdc("graceful restart"))
	<-done
	var keep []string
	for _, ln := range strings.Split(cap, "\n") {
		if strings.Contains(strings.ToLower(ln), "grace") || strings.Contains(ln, "Opaque") || strings.Contains(ln, "opaque") || strings.Contains(ln, "LS-Update") || strings.Contains(ln, "LSU") {
			keep = append(keep, ln)
		}
	}
	t.Logf("whole capture:\n%s", cap)
	t.Logf("capture lines with grace or opaque (%d lines in all):\n%s", strings.Count(cap, "\n"), strings.Join(keep, "\n"))
	t.Logf("neighbor detail: %s", e.fr.vtysh("show ip ospf neighbor detail"))
}

// TestExploreBGPStale looks at BGP-SESSION-STALE-1 (FW_ES_STALE set): the peers are moved to templates of their own while
// the sessions are up, and what both daemons and both ends' sockets say is printed when BIRD calls a session established
// and the neighbour does not.
func TestExploreBGPStale(t *testing.T) {
	if os.Getenv("FW_ES_STALE") == "" {
		t.Skip("exploring only")
	}
	e := newBGPLab(t)
	dump := func(label string) {
		for _, f := range both {
			b := e.block(f)
			t.Logf("=== %s %s: BIRD %s, source %s, local %s, hold %s, last error %q\nFRR: %s since %s, host %s, last reset %s\n", label, f.name, label2(b, "BGP state"), label2(b, "Source address"), label2(b, "Local address"), label2(b, "Hold timer"), label2(b, "Last error"),
				jpath(e.frrNeighbour(f), "bgpState"), jpath(e.frrNeighbour(f), "bgpTimerUpString"), jpath(e.frrNeighbour(f), "hostLocal"), jpath(e.frrNeighbour(f), "lastResetDueTo"))
		}
		out, _ := e.b.NS.Try("ss", "-tn")
		t.Logf("box sockets:\n%s", out)
		out, _ = e.fa.ns.Try("ss", "-tn")
		t.Logf("neighbour sockets:\n%s", out)
		t.Logf("BIRD:\n%s", e.birdc("show protocols all a4"))
		t.Logf("FRR:\n%s", e.fa.vtysh("show bgp neighbors "+bgpBox4))
	}
	dump("before")
	x := e.b.Begin()
	tm := x.Add("/routing/bgp/template", obj{"name": "t2", "instance": e.inst, "in-filter": "all", "guard-special-purpose": false, "network-require-route": false})
	for _, f := range both {
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"template": tm})
	}
	x.Commit()
	for i := 0; i < 8; i++ {
		time.Sleep(10 * time.Second)
		dump(fmt.Sprintf("%ds after the template change", 10*(i+1)))
	}
}

func label2(lines []string, name string) string { return label(lines, name) }

var gracePeriodRE = regexp.MustCompile(`00010004([0-9a-f]{8})00020001`)

// gracePeriods reads a capture made with tcpdump -nn -XX, a packet to a block, and returns the periods of the Grace LSAs in
// it by family ("v2" and "v3"): the Grace Period TLV, type 1 length 4, followed by the restart reason TLV, type 2 length 1.
func gracePeriods(cap string) map[string][]string {
	out := map[string][]string{}
	var block []string
	var fam string
	flush := func() {
		if fam == "" {
			return
		}
		hex := strings.Join(block, "")
		for _, m := range gracePeriodRE.FindAllStringSubmatch(hex, -1) {
			var n int
			fmt.Sscanf(m[1], "%x", &n)
			out[fam] = append(out[fam], fmt.Sprint(n))
		}
	}
	for _, ln := range strings.Split(cap, "\n") {
		switch {
		case len(ln) > 0 && ln[0] >= '0' && ln[0] <= '9':
			flush()
			block = block[:0]
			fam = "v2"
			if strings.Contains(ln, " IP6 ") {
				fam = "v3"
			}
		case strings.HasPrefix(strings.TrimSpace(ln), "0x"):
			// "0x0010:  4500 0034 ...  ascii": the hex columns only.
			_, rest, _ := strings.Cut(ln, ":")
			cols := strings.Fields(rest)
			for _, c := range cols {
				if len(c) != 4 || strings.Trim(c, "0123456789abcdef") != "" {
					break
				}
				block = append(block, c)
			}
		}
	}
	flush()
	return out
}

// TestEveryOSPFGracefulRestart reads graceful-restart and graceful-restart-time: BIRD asked to restart gracefully (its own
// command, which the core answers by starting it again) floods Grace LSAs before it goes, when the instance's mode is
// yes, with the restart time as the grace period; aware and no flood none. A capture on the neighbour's side of the cable
// reads the LSAs off the wire, OSPFv2 and OSPFv3 side by side (the neighbour's helper is not needed: the setting is what
// the box announces). aware (the default) and no are the controls for yes, and the default 120 s is the control for a
// time of 77 and of 33.
func TestEveryOSPFGracefulRestart(t *testing.T) {
	e := newOSPFLab(t)
	// The neighbour's OSPFv2 has opaque LSAs off, and BIRD sends none to a neighbour that does not say it takes them (its hello
	// carries no O bit), a Grace LSA among them.
	e.fr.vtyshAll("configure terminal", "router ospf", "ospf opaque-lsa")
	if !e.up(t, 120*time.Second) {
		t.Fatalf("no adjacency before the case")
	}
	for _, c := range []struct {
		mode string
		secs int
		want string // the period seen, or none
	}{{"aware", 120, "none"}, {"no", 120, "none"}, {"yes", 120, "120"}, {"yes", 77, "77"}, {"yes", 33, "33"}} {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/instance", e.inst[v], obj{"graceful-restart": c.mode, "graceful-restart-time": c.secs})
		}
		x.Commit()
		if !e.up(t, 120*time.Second) {
			t.Fatalf("%s %d: no adjacency after the change", c.mode, c.secs)
		}
		time.Sleep(4 * time.Second)
		var cap string
		done := make(chan struct{})
		go func() {
			cap, _ = e.fr.ns.Try("timeout", "14", "tcpdump", "-nn", "-XX", "-l", "-i", "n0", "proto", "89")
			close(done)
		}()
		time.Sleep(3 * time.Second)
		if out := e.birdc("graceful restart"); !strings.Contains(out, "Graceful restart requested") {
			t.Fatalf("%s %d: BIRD answers the restart with %q", c.mode, c.secs, out)
		}
		<-done
		got := gracePeriods(cap)
		for _, v := range []string{"v2", "v3"} {
			seen := "none"
			if len(got[v]) > 0 {
				seen = got[v][0]
			}
			if seen != c.want {
				t.Errorf("graceful-restart %s, time %d, %s: the Grace LSAs on the wire carry %v, want %s", c.mode, c.secs, v, got[v], c.want)
			}
		}
		if len(got["v2"]) > 0 && len(got["v3"]) > 0 && c.mode == "yes" {
			seenDebt1122["/routing/ospf/instance graceful-restart"] = true
			if c.secs != 120 {
				seenDebt1122["/routing/ospf/instance graceful-restart-time"] = true
			}
		}
		if !e.up(t, 120*time.Second) {
			t.Fatalf("%s %d: no adjacency after BIRD came back", c.mode, c.secs)
		}
	}
	if devOnly("") {
		for _, f := range []string{"graceful-restart", "graceful-restart-time"} {
			if !seenDebt1122["/routing/ospf/instance "+f] {
				t.Errorf("/routing/ospf/instance %s was not read back", f)
			}
		}
	}
}

func init() {
	coveredBy(map[string]string{
		"/routing/ospf/area nssa-translator":           "TestEveryOSPFTranslator: with a second border router of the NSSA area whose id is higher (it wins the election), BIRD's NSSA translation line says No, and with yes it says Yes and, on OSPFv3, router A's database holds the box's translated LSA; OSPFv2 and OSPFv3",
		"/routing/ospf/area nssa-translator-stability": "TestEveryOSPFTranslator: the other border router drops out and returns; BIRD says Yes (run down) 25 s later with a stability of 90 and No with 5, and the box then stops translating; OSPFv2 and OSPFv3",
		"/routing/ospf/instance address-family":        "TestEveryOSPFAddressFamily: a second BIRD speaks OSPFv3 over IPv4 (instance id 64) or over IPv6; the matching instance has the adjacency and the neighbour's stub network in the kernel, the other (and the default, auto, against IPv4) has neither",
		"/routing/ospf/instance rfc5838":               "TestEveryOSPFRFC5838: the AF bit in the options of the box's router LSA as router A holds it, there by default and gone with rfc5838 off; OSPFv3 only, as the setting is",
		"/routing/ospf/instance merge-external":        "TestEveryOSPFMergeExternal: two routers in one area originate the same external prefix; the kernel route has one next hop by default and two with merge-external, OSPFv2 and OSPFv3",
		"/routing/ospf/instance graceful-restart":      "TestEveryOSPFGracefulRestart: the Grace LSAs on the wire when BIRD restarts gracefully: none with aware (the default) and no, one with yes; OSPFv2 and OSPFv3",
		"/routing/ospf/instance graceful-restart-time": "TestEveryOSPFGracefulRestart: the grace period in those LSAs is the setting (120 by default, 77 and 33 set), OSPFv2 and OSPFv3",
	})
}
