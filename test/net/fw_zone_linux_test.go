//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// threeZones is a box with a client, a server and a third host, each in a zone of its own.
type threeZones struct {
	b             *Box
	lan, wan, dmz *fwHost
}

func newThreeZones(t *testing.T) *threeZones {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan, dmz := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "dmz0", 3)
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, dmz} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Commit()
	return &threeZones{b, lan, wan, dmz}
}

func serveAll(t *testing.T, h *fwHost, tcp, udp []int) {
	t.Helper()
	serveMany(t, h.ns, h.name, []string{h.addr4, h.addr6}, tcp, udp)
}

// T-ZONE-1 and the shape of everything else: with no rule nothing passes, and a rule opens exactly
// what it says, between exactly those zones, on both families.
func TestZoneRuleOpensExactlyWhatItSays(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443, 80}, nil)
	serveAll(t, z.dmz, []int{443}, nil)
	for _, f := range fams {
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "no rule, "+f.name)
	}
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "the rule's own traffic, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 80), "another port, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 443), "another zone, "+f.name)
		wantNoAnswer(t, z.wan.ns, "tcp", joinPort(z.lan.addr(f), 443), "the reverse pair, "+f.name)
	}
	// Host exception: one address, in the pair, on each family.
	x = z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "dst-address": []string{z.dmz.addr4, z.dmz.addr6}, "protocol": []string{"tcp"}, "dst-port": []string{"443"}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 443), "dmz0", "the exception, "+f.name)
	}
}

// T-ZONE-3: self rules apply to traffic to and from the router, for each zone.
func TestSelfRulesApply(t *testing.T) {
	z := newThreeZones(t)
	for _, f := range fams {
		serve(t, z.b.NS, "tcp", joinPort(z.lan.gw(f), 2222), "box")
		serve(t, z.b.NS, "tcp", joinPort(z.wan.gw(f), 2222), "box")
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 2222), "to self with no rule, "+f.name)
	}
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"2222"}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 2222), "box", "to self with a rule, "+f.name)
		// The same address from the other zone's side, and the other zone's own address: only LAN has a rule.
		wantNoAnswer(t, z.wan.ns, "tcp", joinPort(z.wan.gw(f), 2222), "self from another zone, "+f.name)
	}
	// The router's own traffic: accepted by default, editable, per zone.
	serveAll(t, z.wan, []int{8080}, nil)
	for _, f := range fams {
		wantAnswer(t, z.b.NS, "tcp", joinPort(z.wan.addr(f), 8080), "wan0", "self -> zone by default, "+f.name)
	}
	x = z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "self", "to": "WAN", "default-action": "drop"})
	x.Commit()
	for _, f := range fams {
		wantNoAnswer(t, z.b.NS, "tcp", joinPort(z.wan.addr(f), 8080), "self -> zone set to drop, "+f.name)
	}
}

// T-ZONE-5: no forwarded ICMP between zones without a rule. A ping is denied, and a rule opens it.
func TestNoForwardedICMPWithoutARule(t *testing.T) {
	z := newThreeZones(t)
	for _, f := range fams {
		if z.lan.ns.Ping(z.wan.addr(f)) {
			t.Errorf("a ping crossed with no rule, %s", f.name)
		}
	}
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"ping"}})
	x.Commit()
	for _, f := range fams {
		if !z.lan.ns.Ping(z.wan.addr(f)) {
			t.Errorf("the ping rule didn't open it, %s, so the denial above says nothing", f.name)
		}
	}
}

// T-ZONE-6: a new interface reaches nothing, including management, from any zone, until it's granted.
func TestNewInterfaceReachesNothing(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}})
	x.Commit()
	// A cable with no zone, then the box's address on it.
	h := addHost(t, z.b, "new0", 9)
	x = z.b.Begin()
	h.addrRows(x)
	if r := x.CommitRaw(); !r.hasProblem("W-FW-01", "warning") {
		t.Errorf("an unzoned interface gave no W-FW-01: %s", r)
	}
	x.commitAcked()
	for _, f := range fams {
		serve(t, z.b.NS, "tcp", joinPort(h.gw(f), 22), "ssh")
		wantNoAnswer(t, h.ns, "tcp", joinPort(z.wan.addr(f), 443), "forwarding from an unzoned interface, "+f.name)
		wantNoAnswer(t, h.ns, "tcp", joinPort(h.gw(f), 22), "management from an unzoned interface, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "control, "+f.name)
	}
	// The matrix says so, and the deny has a stable prefix that gets logged.
	m := z.b.Action("/rest/firewall/policy/action/matrix", obj{})
	if !strings.Contains(fmt.Sprint(m["unzoned-interfaces"]), "new0") {
		t.Errorf("the matrix doesn't list the unzoned interface: %v", m["unzoned-interfaces"])
	}
	eventually(t, 3*time.Second, "the log has the unzoned deny", func() bool {
		lines := z.b.Action("/rest/firewall/settings/action/recent-log", obj{})
		return strings.Contains(fmt.Sprint(lines["lines"]), "fw:unzoned:deny")
	})
	// Granting it works, by zone and by management, and nothing else opens.
	x = z.b.Begin()
	x.Add("/firewall/zone", obj{"name": "NEW", "interfaces": []string{"new0"}, "management": []string{"ssh"}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, h.ns, "tcp", joinPort(h.gw(f), 22), "ssh", "management once granted, "+f.name)
		wantNoAnswer(t, h.ns, "tcp", joinPort(z.wan.addr(f), 443), "a zone with no rule, "+f.name)
	}
}

// T-ZONE-4: default drops log with the pair, and the rate limit works: a flood of denied traffic
// logs at the rate, while its counter sees it all.
func TestDefaultDropLogsWithItsPairAtARate(t *testing.T) {
	z := newThreeZones(t)
	x := z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "log-default": true, "log-default-rate": "5/second:1"})
	x.Commit()
	for _, f := range fams {
		before := nftCounter(t, z.b.NS, "p_LAN.WAN.default")
		// 200 pings 5 ms apart: a second of traffic.
		args := []string{"-c", "200", "-i", "0.005", "-q", "-W", "1", z.wan.addr(f)}
		z.lan.ns.Try("ping", args...)
		got := nftCounter(t, z.b.NS, "p_LAN.WAN.default") - before
		if got < 150 {
			t.Errorf("%s: the default row's counter saw %d of 200, so this doesn't show a limit", f.name, got)
		}
		time.Sleep(300 * time.Millisecond)
		lines := z.b.Action("/rest/firewall/settings/action/recent-log", obj{"limit": 10000})
		text := fmt.Sprint(lines["lines"])
		n := strings.Count(text, "fw:LAN>WAN:default-drop")
		if n == 0 {
			t.Errorf("%s: nothing logged with the pair's prefix: %s", f.name, text[:min(len(text), 300)])
		}
		if n > 40 {
			t.Errorf("%s: %d log lines from a second of traffic at 5 a second", f.name, n)
		}
		t.Logf("%s: %d packets, %d logged in total so far", f.name, got, n)
	}
}

// T-ZONE-7: implicit rows have counters, can be turned off, and are scoped to their pair.
func TestImplicitRowsCountAndTurnOff(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	pol := x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "DMZ"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "control, "+f.name)
	}
	if n := nftCounter(t, z.b.NS, "p_LAN.WAN.established"); n == 0 {
		t.Error("the implicit established row in LAN>WAN has a counter of 0, after traffic")
	}
	if n := nftCounter(t, z.b.NS, "p_LAN.DMZ.established"); n != 0 {
		t.Errorf("another pair's established row counted %d: rows aren't scoped to their pair", n)
	}
	if !strings.Contains(chainText(t, z.b.NS, "pair_LAN.WAN"), "implicit:icmp-errors") {
		t.Error("no ICMP errors row in a stateful pair")
	}
	// Turned off, it's gone from the kernel, and the traffic it carried stops.
	x = z.b.Begin()
	x.Set("/firewall/policy", pol, obj{"implicit-established": false})
	x.commitAcked()
	if strings.Contains(chainText(t, z.b.NS, "pair_LAN.WAN"), "implicit:established") {
		t.Error("implicit-established=no left the row in the kernel")
	}
	x = z.b.Begin()
	x.Set("/firewall/policy", pol, obj{"implicit-established": true})
	x.Commit()
	if !strings.Contains(chainText(t, z.b.NS, "pair_LAN.WAN"), "implicit:established") {
		t.Error("implicit-established=yes didn't bring the row back")
	}
}

func chainText(t testing.TB, n *NS, chain string) string {
	t.Helper()
	out, err := n.Try("nft", "list", "chain", "inet", "flintwall", chain)
	if err != nil {
		t.Fatalf("nft list chain %s: %v\n%s", chain, err, out)
	}
	return out
}

// T-ZONE-2: traffic to a public address routed through a VPN isn't allowed by ZONE -> INTERNET.
// Policy follows where traffic goes, not what its addresses look like.
func TestPolicyFollowsTheRoute(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, inet, vpn := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "vpn0", 3)
	far := map[string]string{"4": "198.51.100.77", "6": "2001:db8:77::77"}
	for _, h := range []*fwHost{inet, vpn} {
		h.ns.IP("addr", "add", far["4"]+"/32", "dev", "lo")
		h.ns.IP("-6", "addr", "add", far["6"]+"/128", "dev", "lo")
		serveMany(t, h.ns, h.name, []string{far["4"], far["6"]}, []int{443}, nil)
	}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, inet, vpn} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "TRUST", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "VPN", "interfaces": []string{"vpn0"}})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "name": "trust-internet"})
	r4 := x.Add("/ip/route", obj{"dst-address": far["4"] + "/32", "gateway": []string{inet.addr4}})
	r6 := x.Add("/ipv6/route", obj{"dst-address": far["6"] + "/128", "gateway": []string{inet.addr6}})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(far[f.pick("4", "6")], 443), "wan0", "control: through INTERNET, "+f.name)
	}
	x = b.Begin()
	x.Set("/ip/route", r4, obj{"gateway": []string{vpn.addr4}})
	x.Set("/ipv6/route", r6, obj{"gateway": []string{vpn.addr6}})
	x.Commit()
	for _, f := range fams {
		wantNoAnswer(t, lan.ns, "tcp", joinPort(far[f.pick("4", "6")], 443), "the same address routed through a VPN, "+f.name)
	}
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "VPN"})
	x.Commit()
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(far[f.pick("4", "6")], 443), "vpn0", "once TRUST -> VPN is allowed, "+f.name)
	}
}
