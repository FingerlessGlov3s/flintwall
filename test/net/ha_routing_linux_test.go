//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// M12 with M11: BIRD on an HA pair (A-397). FRR in the server's namespace, on the WAN segment, is
// the neighbour of both boxes. Everything is read from the server's kernel, FRR's own view and
// BIRD's own socket, never through the product. Both families, each with its control.

// lanRoute is the server's route to the LAN prefix of a family: its protocol and every gateway.
func lanRoute(n *NS, f family) (proto string, gws []string) {
	dst := f.pick("192.0.2.0/24", "2001:db8:1::/64")
	for _, r := range n.routes(f, "main") {
		if r["dst"] != dst {
			continue
		}
		proto = fmt.Sprint(r["protocol"])
		if g, ok := r["gateway"].(string); ok {
			gws = append(gws, g)
		}
		if nhs, ok := r["nexthops"].([]any); ok {
			for _, nh := range nhs {
				if m, ok := nh.(map[string]any); ok {
					if g, ok := m["gateway"].(string); ok {
						gws = append(gws, g)
					}
				}
			}
		}
	}
	return proto, gws
}

// whose says which box a gateway is: A or B by that box's own address on wan0, VIP for the pair's
// VIP on either family, or the address itself when it's neither.
func whose(p *haPair, gw string) string {
	if gw == "198.51.100.1" || gw == "2001:db8:2::1" {
		return "VIP"
	}
	if gw == "fe80::1" {
		return holder(p, gw)
	}
	for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
		for _, a := range b.NS.Addrs("wan0") {
			if strings.HasPrefix(a, gw+"/") {
				return name
			}
		}
	}
	return gw
}

// dynamicOnly takes the server's static routes to the LAN out, which newHAPair put in for the
// flow tests: the kernel prefers them to FRR's, so with them in, the server's route read the VIP
// whatever BGP or OSPF said (the lab's first routing round). The routes read after are FRR's own.
func dynamicOnly(p *haPair) {
	p.server.IP("route", "del", "192.0.2.0/24")
	p.server.IP("-6", "route", "del", "2001:db8:1::/64")
}

// holder says which box has the VIP's link-local, A or B, by the MAC the server's kernel resolved
// it to, against each box's wan0: BIRD's OSPFv3 on the active speaks from it (M12-7), so the next
// hop names the VIP and only the neighbour table says whose it is. "VIP" when nothing resolved.
func holder(p *haPair, gw string) string {
	p.server.Try("ping", "-6", "-c", "1", "-W", "1", gw+"%e0")
	out, _ := p.server.Try("ip", "-6", "neigh", "show", gw, "dev", "e0")
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] != "lladdr" {
			continue
		}
		for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
			if mac, _ := b.NS.LinkJSON("wan0")["address"].(string); strings.EqualFold(mac, f[i+1]) {
				return name
			}
		}
	}
	return "VIP"
}

func whoseAll(p *haPair, gws []string) string {
	var out []string
	for _, g := range gws {
		out = append(out, whose(p, g))
	}
	return strings.Join(out, ",")
}

func birdc(b *Box, cmd string) string {
	out, _ := b.NS.Try("/usr/sbin/birdc", "-s", filepath.Join(b.dir, "bird-run", "bird.ctl"), cmd)
	return out
}

// TestHABGPDualSession: each box peers from its own address, node-scoped, and announces the LAN with
// the VIP as next hop, so the server has two paths and forwards to the VIP. A failover is no BGP
// event: the route never leaves and never changes. The control: without the VIP next hop (W-HA-8's
// case) the server's route points at a box's own address.
func TestHABGPDualSession(t *testing.T) {
	requireBIRD(t)
	p := newHAPair(t, nil)
	dynamicOnly(p)
	fr := startFRR(t, p.server, map[string]string{"bgpd": `hostname srv
router bgp 64496
 bgp router-id 198.51.100.10
 no bgp ebgp-requires-policy
 neighbor 198.51.100.2 remote-as 64512
 neighbor 198.51.100.3 remote-as 64512
 neighbor 2001:db8:2::2 remote-as 64512
 neighbor 2001:db8:2::3 remote-as 64512
 neighbor 198.51.100.2 timers 3 9
 neighbor 198.51.100.3 timers 3 9
 neighbor 2001:db8:2::2 timers 3 9
 neighbor 2001:db8:2::3 timers 3 9
 address-family ipv4 unicast
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.3 activate
  no neighbor 2001:db8:2::2 activate
  no neighbor 2001:db8:2::3 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:2::2 activate
  neighbor 2001:db8:2::3 activate
 exit-address-family
`})
	// Shared config, on the primary only: it replicates to B, whose local-address stays auto, its own.
	x := p.a.Begin()
	x.Add("/routing/filter", obj{"chain": "in", "match-prefix": []string{"0.0.0.0/0", "::/0"}, "action": "accept"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	peers := map[string]string{}
	for _, f := range both {
		name := "srv" + f.pick("4", "6")
		peers[f.name] = x.Add("/routing/bgp/peer", obj{"name": name, "instance": inst, "remote-address": f.pick("198.51.100.10", "2001:db8:2::10"),
			"remote-as": 64496, "in-filter": "in", "hold-time": 9, "keepalive-time": 3,
			"network": []string{f.pick("192.0.2.0/24", "2001:db8:1::/64")}, "next-hop-address": []string{f.pick("198.51.100.1", "2001:db8:2::1")}})
	}
	applied(t, x.commitAcked())
	for _, f := range both {
		f := f
		af, pfx := f.pick("ipv4", "ipv6"), f.pick("192.0.2.0/24", "2001:db8:1::/64")
		eventually(t, 90*time.Second, f.name+": the server has both boxes' paths", func() bool {
			return strings.Contains(fr.vtysh(fmt.Sprintf("show bgp %s unicast %s", af, pfx)), "2 available")
		})
		eventually(t, 30*time.Second, f.name+": the server forwards to the VIP", func() bool {
			proto, gws := lanRoute(p.server, f)
			return proto == "bgp" && len(gws) > 0 && whoseAll(p, gws) == "VIP"
		})
	}
	if t.Failed() {
		for _, f := range both {
			proto, gws := lanRoute(p.server, f)
			t.Logf("%s: %s via %v (%s)", f.name, proto, gws, whoseAll(p, gws))
		}
		t.Logf("FRR: %s", fr.vtysh("show bgp ipv6 unicast 2001:db8:1::/64"))
		return
	}
	// The failover: sample the server's routes all through it. Any moment with no route, or a route
	// not to the VIP, is a BGP event the dual-session mode promises there isn't.
	plannedFailover(t, p.a)
	deadline := time.Now().Add(20 * time.Second)
	bad := map[string]string{}
	for time.Now().Before(deadline) {
		for _, f := range both {
			if _, gws := lanRoute(p.server, f); len(gws) == 0 || whoseAll(p, gws) != "VIP" {
				bad[f.name] = fmt.Sprintf("%v (%s) at %s", gws, whoseAll(p, gws), time.Now().Format("15:04:05.000"))
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	p.waitRoles(t, "fault", "active")
	// The takeover's steps, and where a slow reconcile's time went (A-777): M12's round measured the
	// routes step at about 4.5 s with BIRD running.
	t.Logf("B's takeover steps: %v", p.b.Status("/system/ha/status", "")["takeover-steps"])
	for _, l := range strings.Split(p.b.Log(), "\n") {
		if strings.Contains(l, "slow pass") {
			t.Logf("B: %s", l)
		}
	}
	for _, f := range both {
		if b, ok := bad[f.name]; ok {
			t.Errorf("%s: the server's route left the VIP during the failover: %s", f.name, b)
		}
		af, pfx := f.pick("ipv4", "ipv6"), f.pick("192.0.2.0/24", "2001:db8:1::/64")
		if out := fr.vtysh(fmt.Sprintf("show bgp %s unicast %s", af, pfx)); !strings.Contains(out, "2 available") {
			t.Errorf("%s: a session dropped at failover:\n%s", f.name, out)
		}
	}
	// The control, committed on A, still the config primary though it's no longer active: without
	// next-hop-address each box announces its own address, and the server's route says so.
	y := p.a.Begin()
	for _, id := range peers {
		y.Set("/routing/bgp/peer", id, obj{"next-hop-address": nil})
	}
	applied(t, y.commitAcked())
	for _, f := range both {
		f := f
		eventually(t, 60*time.Second, f.name+" control: the server forwards to a box's own address", func() bool {
			_, gws := lanRoute(p.server, f)
			w := whoseAll(p, gws)
			return w == "A" || w == "B"
		})
	}
}

// remoteRID is FRR's view of a neighbour: its BGP identifier, once established, else "".
func remoteRID(fr *frr, addr string) string {
	out := fr.vtysh("show bgp neighbors " + addr)
	m := regexp.MustCompile(`remote router ID ([0-9.]+)`).FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "BGP state = Established") {
		return ""
	}
	return m[1]
}

// TestHABGPActiveOnlyRouterID: an active-only peer on each family, from the VIP on whichever box is
// active, to FRR, which knows one neighbour per family, the VIP. With each box's own router id,
// both boxes' status says W-HA-9, and after a failover FRR sees another BGP identifier from the
// same address: the control, showing the check reads each box. With ha-router-id set the warning
// goes, and FRR sees 192.0.2.250 from B and, after failing back, from A (A-659).
func TestHABGPActiveOnlyRouterID(t *testing.T) {
	requireBIRD(t)
	p := newHAPair(t, nil)
	fr := startFRR(t, p.server, map[string]string{"bgpd": `hostname srv
router bgp 64496
 bgp router-id 198.51.100.10
 no bgp ebgp-requires-policy
 neighbor 198.51.100.1 remote-as 64512
 neighbor 2001:db8:2::1 remote-as 64512
 neighbor 198.51.100.1 timers 3 9
 neighbor 2001:db8:2::1 timers 3 9
 address-family ipv4 unicast
  neighbor 198.51.100.1 activate
  no neighbor 2001:db8:2::1 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:2::1 activate
 exit-address-family
`})
	vip := func(f family) string { return f.pick("198.51.100.1", "2001:db8:2::1") }
	x := p.a.Begin()
	x.Add("/routing/filter", obj{"chain": "in", "match-prefix": []string{"0.0.0.0/0", "::/0"}, "action": "accept"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	peers := map[string]string{}
	for _, f := range both {
		peers[f.name] = x.Add("/routing/bgp/peer", obj{"name": "srv" + f.pick("4", "6"), "instance": inst, "remote-address": f.pick("198.51.100.10", "2001:db8:2::10"),
			"remote-as": 64496, "in-filter": "in", "hold-time": 9, "keepalive-time": 3, "local-address": vip(f)})
	}
	x.Set("/system/ha", "", obj{"active-only": []string{"/routing/bgp/peer:srv4", "/routing/bgp/peer:srv6"}})
	applied(t, x.commitAcked())
	// local-address is node-scoped: B sets the VIP as its own, once the peers have replicated.
	eventually(t, 30*time.Second, "the peers reach B", func() bool { return len(p.b.Rows("/rest/routing/bgp/peer")) == 2 })
	y := p.b.Begin()
	for _, f := range both {
		y.Set("/routing/bgp/peer", peers[f.name], obj{"local-address": vip(f)})
	}
	applied(t, y.commitAcked())
	rid := func(want string) map[string]string {
		got := map[string]string{}
		for _, f := range both {
			f := f
			eventually(t, 90*time.Second, f.name+": FRR's session to the VIP is up "+want, func() bool {
				got[f.name] = remoteRID(fr, vip(f))
				return got[f.name] != "" && (want == "" || got[f.name] == want)
			})
		}
		return got
	}
	mismatch := func(b *Box) string { s, _ := b.Status("/system/ha/status", "")["instance-mismatch"].(string); return s }
	onA := rid("")
	for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
		b := b
		eventually(t, 30*time.Second, name+" says W-HA-9 for both peers", func() bool {
			m := mismatch(b)
			return strings.Contains(m, "W-HA-9: the active-only BGP peer srv4") && strings.Contains(m, "W-HA-9: the active-only BGP peer srv6")
		})
	}
	// The control: B's own id, different from A's, on the same neighbour address.
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	for _, f := range both {
		f := f
		eventually(t, 90*time.Second, f.name+": FRR sees B's own id", func() bool {
			r := remoteRID(fr, vip(f))
			return r != "" && r != onA[f.name]
		})
	}
	if t.Failed() {
		t.Logf("FRR: %s", fr.vtysh("show bgp summary"))
		return
	}
	// The pair's id, committed on A, the config primary though B is active.
	z := p.a.Begin()
	z.Set("/routing/bgp/instance", inst, obj{"ha-router-id": "192.0.2.250"})
	applied(t, z.commitAcked())
	rid("192.0.2.250")
	for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
		b := b
		eventually(t, 30*time.Second, name+" no longer says W-HA-9", func() bool { return !strings.Contains(mismatch(b), "W-HA-9") })
	}
	// Failing back: A's sessions carry the same id.
	p.a.Action("/rest/system/ha/action/clear-failover", obj{})
	p.waitRoles(t, "standby", "active")
	// B decides on A's heartbeat, sent each second: B refuses while the last one still says fault.
	eventually(t, 10*time.Second, "B hears A standby", func() bool { return p.b.Status("/system/ha/status", "")["peer-role"] == "standby" })
	plannedFailover(t, p.b)
	p.waitRoles(t, "active", "fault")
	rid("192.0.2.250")
	t.Logf("FRR after failing back: %s", fr.vtysh("show bgp summary"))
}

// TestHAOSPFStandby: both boxes run OSPFv2 and OSPFv3 on wan0, with lan0 passive, a stub link on
// each. The standby is a stub router at cost 65535, so the server reaches the LAN through the
// active only, never shared with the standby (M12-3). After a failover it reaches it through B
// only: the control, showing the check sees each box. BIRD's own view of the standby is read too.
func TestHAOSPFStandby(t *testing.T) {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	p := newHAPair(t, nil)
	dynamicOnly(p)
	fr := startFRR(t, p.server, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 198.51.100.10\n network 198.51.100.0/24 area 0\n",
		"ospf6d": "interface e0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 198.51.100.10\n",
	})
	x := p.a.Begin()
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"wan0"}})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0"}, "passive": "yes"})
	}
	applied(t, x.commitAcked())
	only := func(want string) {
		for _, f := range both {
			f := f
			eventually(t, 120*time.Second, fmt.Sprintf("%s: the server reaches the LAN through %s only", f.name, want), func() bool {
				proto, gws := lanRoute(p.server, f)
				return proto == "ospf" && len(gws) > 0 && whoseAll(p, gws) == want
			})
		}
	}
	only("A")
	if t.Failed() {
		for _, f := range both {
			proto, gws := lanRoute(p.server, f)
			t.Logf("%s: %s via %v (%s)", f.name, proto, gws, whoseAll(p, gws))
		}
		t.Logf("FRR v2 neighbours: %s\nv3: %s", fr.vtysh("show ip ospf neighbor"), fr.vtysh("show ipv6 ospf6 neighbor"))
		t.Logf("B's BIRD: %s", birdc(p.b, "show ospf interface"))
		return
	}
	// BIRD's own view of the standby: a stub router, every interface at 65535; the active not.
	if _, err := os.Stat("/usr/sbin/birdc"); err == nil {
		for _, c := range []struct {
			b    *Box
			name string
			stub bool
		}{{p.a, "A", false}, {p.b, "B", true}} {
			proto := birdc(c.b, "show protocols all")
			ifs := birdc(c.b, "show ospf interface")
			if c.stub != strings.Contains(ifs, "Cost: 65535") {
				t.Errorf("%s: cost 65535 is %v in BIRD's view, want %v:\n%s", c.name, !c.stub, c.stub, ifs)
			}
			t.Logf("%s's OSPF protocols:\n%s", c.name, proto)
		}
	}
	// Adjacencies across the failover: logged, not failed, as the audit's reload measurement is.
	before := fr.vtysh("show ip ospf neighbor") + fr.vtysh("show ipv6 ospf6 neighbor")
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	only("B")
	t.Logf("FRR's neighbours before the failover:\n%s\nafter:\n%s", before, fr.vtysh("show ip ospf neighbor")+fr.vtysh("show ipv6 ospf6 neighbor"))
}
