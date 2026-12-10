//go:build linux

package nettest

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The BFD session list and a BGP instance's config, through the API (the show actions that were declared and did
// nothing). A neighbour that asks makes one session in each family; the control is that the unfiltered list holds
// both, and each filter keeps the one it names and drops the other. Both families (the box's sessions are to an IPv4
// and an IPv6 address).
func TestR8DataBFDShowSessionsAndInstanceConfig(t *testing.T) {
	l := newBFDLab(t)
	x := l.b.Begin()
	x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/bfd", obj{"name": "n4", "scope": "neighbor", "neighbor-address": bfdFar4, "neighbor-interface": "wan0"})
	x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": bfdFar6, "neighbor-interface": "wan0"})
	x.Commit()
	l.neighbour("interface \"isp0\" { min rx interval 300 ms; min tx interval 300 ms; idle tx interval 1 s; multiplier 3; };\nneighbor " + bfdBox4 + " dev \"isp0\";\nneighbor " + bfdBox6 + " dev \"isp0\";")
	for _, far := range []string{bfdFar4, bfdFar6} {
		if !poll(40*time.Second, func() bool { return l.boxSession(far) == "Up" }) {
			t.Fatalf("no session up to %s: %s", far, l.birdc("show bfd sessions all"))
		}
	}
	list := func(args obj) []obj {
		t.Helper()
		var out []obj
		for _, s := range l.b.Action("/rest/routing/bfd/session/action/show-sessions", args)["sessions"].([]any) {
			out = append(out, s.(obj))
		}
		return out
	}
	addrs := func(rows []obj) map[string]bool {
		m := map[string]bool{}
		for _, r := range rows {
			a, _ := r["address"].(string)
			if p, err := netip.ParseAddr(strings.SplitN(a, "%", 2)[0]); err == nil {
				m[p.String()] = true
			}
		}
		return m
	}
	all := addrs(list(obj{}))
	if !all[bfdFar4] || !all[bfdFar6] {
		t.Fatalf("the unfiltered list has %v, want both %s and %s: the control for the filters cannot read", all, bfdFar4, bfdFar6)
	}
	if got := addrs(list(obj{"family": "ipv6"})); !got[bfdFar6] || got[bfdFar4] {
		t.Errorf("family ipv6 kept %v", got)
	}
	if got := addrs(list(obj{"family": "ipv4"})); !got[bfdFar4] || got[bfdFar6] {
		t.Errorf("family ipv4 kept %v", got)
	}
	if got := addrs(list(obj{"address": bfdFar6})); len(got) != 1 || !got[bfdFar6] {
		t.Errorf("address %s kept %v", bfdFar6, got)
	}
	if got := list(obj{"type": "multihop"}); len(got) != 0 {
		t.Errorf("type multihop kept %d direct sessions", len(got))
	}
	if got := list(obj{"type": "direct"}); len(got) < 2 {
		t.Errorf("type direct kept %d sessions, want both", len(got))
	}

	// The instance's config is its peers' protocols (an empty answer was the fault), and the daemon's own text for
	// them is what the same peer says on its own.
	inst := l.b.Action("/rest/routing/bgp/instance/"+l.inst+"/action/show-config", obj{})
	txt, _ := inst["config"].(string)
	if !strings.Contains(txt, "protocol bgp") || !strings.Contains(txt, "64512") {
		t.Errorf("the instance's config is %q, want its peers' protocols with its AS", txt)
	}
	peer, _ := l.b.Action("/rest/routing/bgp/peer/"+l.peers["ipv6"]+"/action/show-config", obj{})["config"].(string)
	if peer == "" || !strings.Contains(txt, strings.TrimSpace(strings.SplitN(peer, "\n", 2)[0])) {
		t.Errorf("the instance's config does not hold the IPv6 peer's first line %q", peer)
	}
}

// The OSPF show actions through the API, against a neighbour that is not BIRD, on both versions: an area's database
// holds the neighbour's router LSA, an interface row's neighbours are the ones on its interfaces only, and a
// neighbour's database is the LSAs of its router. The control is a second interface row, passive and with no
// neighbour, whose list is empty while the first one's is not.
func TestR8DataOSPFShowActions(t *testing.T) {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "2001:db8:41::2/64", "dev", "n0")
	startFRR(t, nb, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n",
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n",
	})
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.81/28", "interface": "lan1"})
	type ver struct{ inst, area, live, idle string }
	vers := map[string]*ver{}
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		live := x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0"}})
		idle := x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan1"}, "passive": "yes"})
		vers[v] = &ver{inst, area, live, idle}
	}
	x.Commit()
	eventually(t, 90*time.Second, "OSPF neighbours full on v2 and v3", func() bool {
		full := 0
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				full++
			}
		}
		return full >= 2
	})
	lines := func(out obj, key string) string {
		var s []string
		if l, ok := out[key].([]any); ok {
			for _, e := range l {
				s = append(s, e.(string))
			}
		}
		return strings.Join(s, "\n")
	}
	for v, w := range vers {
		db := lines(b.Action("/rest/routing/ospf/area/"+w.area+"/action/show-lsdb", obj{}), "reply")
		if !strings.Contains(db, "192.0.2.65") {
			t.Errorf("version %s: the area's database does not hold the neighbour's router LSA: %q", v, db)
		}
		// The instance's own show actions (the daemon reads the protocol as a bare symbol: a quoted name was a syntax error).
		inst := "/rest/routing/ospf/instance/" + w.inst + "/action/"
		if db := lines(b.Action(inst+"show-lsdb", obj{"area": "0", "router": "192.0.2.65"}), "reply"); !strings.Contains(db, "192.0.2.65") {
			t.Errorf("version %s: the instance's database narrowed to the neighbour's router holds no LSA of it: %q", v, db)
		}
		if db := lines(b.Action(inst+"show-lsdb", obj{"area": "0", "router": "192.0.2.77"}), "reply"); strings.Contains(db, "192.0.2.65") {
			t.Errorf("version %s: the database narrowed to a router that is not there still holds the neighbour's LSA: %q", v, db)
		}
		for _, name := range []string{"show-state", "show-topology"} {
			if out := lines(b.Action(inst+name, obj{}), "reply"); strings.TrimSpace(out) == "" {
				t.Errorf("version %s: %s answered nothing", v, name)
			}
		}
		n := b.Action("/rest/routing/ospf/interface/"+w.live+"/action/show-neighbors", obj{})["neighbors"].([]any)
		if len(n) == 0 {
			t.Errorf("version %s: the interface row with the neighbour lists none", v)
		}
		for _, r := range n {
			if r.(obj)["interface"] != "lan0" {
				t.Errorf("version %s: a neighbour on %v listed for a row of lan0", v, r.(obj)["interface"])
			}
		}
		if n := b.Action("/rest/routing/ospf/interface/"+w.idle+"/action/show-neighbors", obj{})["neighbors"].([]any); len(n) != 0 {
			t.Errorf("version %s: the passive row on lan1 lists %d neighbours", v, len(n))
		}
	}
	for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
		id, _ := n["id"].(string)
		db := lines(b.Action("/rest/routing/ospf/neighbor/"+url.PathEscape(id)+"/action/show-lsdb", obj{}), "reply")
		if !strings.Contains(db, "192.0.2.65") {
			t.Errorf("neighbour %s: its database answer holds no LSA of its router: %q", id, db)
		}
	}
}
