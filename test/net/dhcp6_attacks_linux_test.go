//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// DHCPv6 against senders that are not what they claim, and the delegation states that follow. IPv6
// only: DHCPv4 has no delegation and its relay is TestDHCPRelay. Messages come from dhcp6Script, byte
// by byte from RFC 8415; what the box did is read from the kernel's routes, nft's ruleset, Kea's own
// counters and the active-lease view.

func pdLAN(t *testing.T) *dhcpLAN {
	t.Helper()
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:0:100::1/64", "interface": "lan0"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "2001:db8:0:100::/56", "delegate-length": 60})
	x.apply()
	eventually(t, 10*time.Second, "lan0 to have no tentative address", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "tentative")
	})
	return l
}

// activePrefix is the active-lease row of a delegated prefix.
func (l *dhcpLAN) activePrefix(pfx string) obj {
	for _, r := range l.b.Rows("/rest/ipv6/dhcp-server/active") {
		if r["type"] == "prefix" && fmt.Sprint(r["address"]) == pfx {
			return r
		}
	}
	return nil
}

// delegate takes a /60 as a client with the given DUID from src, retrying while Kea starts. It returns
// the prefix and the server's id.
func delegate(t *testing.T, ns *NS, src, duid string, iaid int, extra map[string]any) (pfx, server string) {
	t.Helper()
	var last map[string]any
	defer func() {
		if pfx == "" {
			t.Logf("the last answer for %s: %v", duid, last)
		}
	}()
	eventually(t, 40*time.Second, "a delegation for "+duid, func() bool {
		a := map[string]any{"mode": "exchange", "iface": "c0", "src": src, "duid": duid, "iaid": iaid, "wait": 2}
		for k, v := range extra {
			a[k] = v
		}
		res := dhcp6(t, ns, a)
		last = res
		if p := prefixesOf(msgAt(res, "reply")); len(p) > 0 {
			pfx, server = p[0], fmt.Sprint(msgAt(res, "advertise")["serverid"])
			return true
		}
		return false
	})
	return
}

// macvlanHost puts a second host on the cable of c0 in ns: its own MAC and link-local address, on the
// same link as the client there.
func macvlanHost(t *testing.T, ns *NS, name string) *NS {
	t.Helper()
	h := newNS(t, name)
	ns.IP("link", "add", "link", "c0", "name", "m0", "type", "macvlan", "mode", "bridge")
	ns.IP("link", "set", "m0", "netns", h.Name)
	h.IP("link", "set", "m0", "up")
	h.IP("link", "set", "lo", "up")
	return h
}

// T-DHCP6-10 (A-970): a host on the client's link that sends a Renew with the router's DUID and
// IAID from its own link-local address does not take the delegation's route. The Renew is real: Kea
// counts it and answers it with the prefix, and the control, a Renew from the router itself, is
// answered the same and raises nothing. After the forged one the route is still by the router's
// address, the lease says whose message it was and which router it kept, and nothing points at the
// forger. IPv6 only.
func TestDHCPv6ForgedRenewKeepsTheRoute(t *testing.T) {
	l := pdLAN(t)
	router := settledLL(t, l.lan, "c0")
	evil := macvlanHost(t, l.lan, "evil")
	forger := settledLL(t, evil, "m0")
	if forger == router {
		t.Fatalf("the forger and the router share %s", router)
	}
	const duid, iaid = "00030001020000000a01", 7
	pfx, server := delegate(t, l.lan, router, duid, iaid, nil)
	routeOf := func() string { return l.b.NS.IP("-6", "route", "show", pfx) }
	eventually(t, 20*time.Second, "the route to "+pfx+" by the router", func() bool {
		return strings.Contains(routeOf(), "via "+router+" dev lan0 proto dhcp")
	})
	row := func() obj {
		r := l.activePrefix(pfx)
		if r == nil {
			t.Fatalf("no active lease for %s", pfx)
		}
		return r
	}
	if r := row(); r["router"] != router || r["router-alarm"] != nil && r["router-alarm"] != "" {
		t.Fatalf("before any Renew: router %v, alarm %v", r["router"], r["router-alarm"])
	}

	// The control: the router's own Renew is answered with the prefix, counted by Kea, and changes
	// nothing.
	renew := func(ns *NS, src, dev string) map[string]any {
		before := l.keaStat(t, 6, "pkt6-renew-received")
		res := dhcp6(t, ns, map[string]any{"mode": "renew", "iface": dev, "src": src, "duid": duid, "iaid": iaid, "prefix": pfx, "server": server, "wait": 3})
		if got := l.keaStat(t, 6, "pkt6-renew-received"); got != before+1 {
			t.Errorf("Kea counted %d Renews from %s, want %d", got, src, before+1)
		}
		return res
	}
	res := renew(l.lan, router, "c0")
	if p := prefixesOf(msgAt(res, "reply")); len(p) != 1 || p[0] != pfx {
		t.Fatalf("the router's own Renew got %v", res)
	}
	time.Sleep(time.Second)
	if r := row(); r["router-alarm"] != nil && r["router-alarm"] != "" || !strings.Contains(routeOf(), "via "+router+" dev lan0") {
		t.Errorf("the router's own Renew raised %v, route %s", r["router-alarm"], routeOf())
	}

	// The forgery.
	res = renew(evil, forger, "m0")
	if p := prefixesOf(msgAt(res, "reply")); len(p) != 1 || p[0] != pfx {
		t.Fatalf("the forged Renew was not answered by Kea, so nothing was tested: %v", res)
	}
	eventually(t, 20*time.Second, "the lease to say a message came from another source", func() bool {
		a := fmt.Sprint(row()["router-alarm"])
		return strings.Contains(a, forger)
	})
	r := routeOf()
	if !strings.Contains(r, "via "+router+" dev lan0 proto dhcp") || strings.Contains(r, forger) {
		t.Errorf("the forged Renew moved the route:\n%s", r)
	}
	if got := row()["router"]; got != router {
		t.Errorf("the lease's router is %v, want %s", got, router)
	}
	// The router answered neighbour discovery, so the alarm names it as well as the forger (A-1357).
	if a := fmt.Sprint(row()["router-alarm"]); !strings.Contains(a, router) || !strings.Contains(a, "still answers") {
		t.Errorf("the alarm doesn't say the router still answers, or name it: %q", a)
	}
	if !strings.Contains(l.b.Log(), "route kept") {
		t.Errorf("no warning in the log:\n%s", l.b.Log())
	}
}

// T-DHCP6-14 (A-1357): a client that changes its link-local address keeps its delegation. The
// route to the prefix is by the old address, which no longer answers, so traffic to the prefix is
// lost; a Renew from the new address makes the box probe the old one with neighbour discovery,
// find it gone, and move the route, after which traffic to the prefix arrives again. The controls
// are the same traffic arriving before the change, and the lost traffic in between: without them the
// pings prove nothing. The hardware address changes too, as it does when a router is replaced. T-DHCP6-10 is the other side, where the old router still answers and the
// route stays. IPv6 only.
func TestDHCPv6DelegationFollowsAClientsNewLinkLocal(t *testing.T) {
	l := pdLAN(t)
	router := settledLL(t, l.lan, "c0")
	const duid, iaid = "00030001020000000a14", 9
	pfx, server := delegate(t, l.lan, router, duid, iaid, nil)
	routeOf := func() string { return l.b.NS.IP("-6", "route", "show", pfx) }
	eventually(t, 20*time.Second, "the route to "+pfx+" by the router", func() bool {
		return strings.Contains(routeOf(), "via "+router+" dev lan0 proto dhcp")
	})
	// A host inside the delegated prefix, behind the router, and the router's way back to the box.
	inside := netip.MustParsePrefix(pfx).Addr().Next().String()
	l.lan.IP("-6", "addr", "add", "2001:db8:0:100::2/64", "dev", "c0", "nodad")
	l.lan.IP("-6", "addr", "add", inside+"/128", "dev", "lo", "nodad")
	l.lan.IP("link", "set", "lo", "up")
	if !l.b.NS.Ping(inside) {
		t.Fatalf("the control failed: %s, inside the prefix, does not answer before anything changed\n%s", inside, routeOf())
	}

	// The client's link-local address changes, and with it its hardware address, as when a router is
	// replaced or its uplink moves to another port: the box's cached neighbour entry for the old
	// address now leads nowhere, so traffic to the prefix is lost until the route moves.
	fresh := "fe80::1:2:3:4"
	l.lan.IP("link", "set", "c0", "address", "02:aa:bb:cc:00:99")
	l.lan.IP("-6", "addr", "del", router+"/64", "dev", "c0")
	l.lan.IP("-6", "addr", "add", fresh+"/64", "dev", "c0", "nodad")
	if l.b.NS.Ping(inside) {
		t.Fatalf("%s answers though the route is by an address that is gone, so the test shows nothing", inside)
	}
	res := dhcp6(t, l.lan, map[string]any{"mode": "renew", "iface": "c0", "src": fresh, "duid": duid, "iaid": iaid, "prefix": pfx, "server": server, "wait": 3})
	if p := prefixesOf(msgAt(res, "reply")); len(p) != 1 || p[0] != pfx {
		t.Fatalf("the Renew from the new address was not answered with the prefix: %v", res)
	}
	eventually(t, 30*time.Second, "the route to move to "+fresh, func() bool {
		return strings.Contains(routeOf(), "via "+fresh+" dev lan0 proto dhcp")
	})
	r := l.activePrefix(pfx)
	if r == nil || r["router"] != fresh || r["router-alarm"] != nil && r["router-alarm"] != "" {
		t.Errorf("the lease after the move: %v", r)
	}
	if strings.Contains(routeOf(), router) {
		t.Errorf("the old router is still in the route:\n%s", routeOf())
	}
	eventually(t, 10*time.Second, "traffic to "+inside+" to arrive again", func() bool { return l.b.NS.Ping(inside) })
	if !strings.Contains(l.b.Log(), "did not answer") {
		t.Errorf("the move was not logged:\n%s", l.b.Log())
	}
}

// T-DHCP6-11: block-access answers a client nothing on a server that has no /64 (delegation
// only, the LAN with a link-local address alone). The control is the same server and pool answering
// another DUID with a prefix in the same minutes, and the same DUID once block-access is off. IPv6 only.
func TestDHCPv6BlockAccessWithoutA64(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	const blocked, other = "00030001020000000b01", "00030001020000000b02"
	x := l.b.Begin()
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": false, "delegate-pool": "2001:db8:0:200::/56", "delegate-length": 60})
	row := x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:0b:01", "block-access": true})
	x.apply()
	if strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "2001:db8") {
		t.Fatal("lan0 has a global address, so this is not the case this test is about")
	}
	ll := settledLL(t, l.lan, "c0")
	settledLL(t, l.b.NS, "lan0")
	// The control first: another DUID is delegated a prefix, so the server is up and serving.
	pfx, _ := delegate(t, l.lan, ll, other, 1, nil)
	if !strings.HasPrefix(pfx, "2001:db8:0:2") || !strings.HasSuffix(pfx, "/60") {
		t.Errorf("the control was delegated %q", pfx)
	}
	for i := 0; i < 2; i++ {
		res := dhcp6(t, l.lan, map[string]any{"mode": "exchange", "iface": "c0", "src": ll, "duid": blocked, "iaid": 1, "wait": 3})
		if msgAt(res, "advertise") != nil {
			t.Fatalf("a blocked DUID was answered: %v", res)
		}
	}
	if st := l.b.Status("/ipv6/dhcp-server/lease", row); st["status"] != "blocked" {
		t.Errorf("the lease's status is %v", st["status"])
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server/lease", row, obj{"block-access": false})
	x.apply()
	pfx2, _ := delegate(t, l.lan, ll, blocked, 1, nil)
	if pfx2 == "" || pfx2 == pfx {
		t.Errorf("unblocked, the DUID was delegated %q (the other holds %q)", pfx2, pfx)
	}
}

// T-DHCP6-12: a DHCPv6 relay with a multicast server opens UDP 547 to the box on its
// upstream-interface alone. With the firewall on, a forged Relay-Reply from another zone and from the
// clients' own side gets nowhere (the relay's counters read zero, no route appears) where the same
// reply from the upstream zone is taken and routed; every sport-547 accept in the ruleset names an
// interface; and with upstream-interface moved to the third zone the same packet from there is taken,
// so it was the scope that stopped it and not a fault in the packet. IPv6 only.
func TestDHCPv6RelayMulticastIsScopedByTheFirewall(t *testing.T) {
	l := &relayLab{dhcpLAN: newDHCPLAN(t, true)}
	l.srv = newNS(t, "srv")
	veth(t, l.b.NS, "up0", l.srv, "s0")
	l.srv.IP("-6", "addr", "add", "2001:db8:ff::2/64", "dev", "s0", "nodad")
	l.srv.IP("-6", "route", "add", "2001:db8:1::/64", "via", "2001:db8:ff::1")
	oth := newNS(t, "oth")
	veth(t, l.b.NS, "dmz0", oth, "o0")
	oth.IP("-6", "addr", "add", "2001:db8:5::2/64", "dev", "o0", "nodad")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "UP", "interfaces": []string{"up0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "dmz0"})
	r6 := x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"ff05::1:3"}, "upstream-interface": "up0"})
	x.apply()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative")
	})
	ll := settledLL(t, l.lan, "c0")
	routes := func() string { return l.b.NS.IP("-6", "route", "show", "proto", "dhcp") }
	st := func() obj { return l.b.Status("/ipv6/dhcp-relay", "lan6") }
	eventually(t, 40*time.Second, "the relay's link address to be lan0's", func() bool { return st()["link-address"] == "2001:db8:1::1" })

	// Every accept for the relay's port in the ruleset names an interface.
	n := 0
	for _, line := range strings.Split(nftList(t, l.b.NS), "\n") {
		if strings.Contains(line, "sport 547") && strings.Contains(line, "dport 547") && strings.Contains(line, "accept") {
			n++
			if !strings.Contains(line, "iifname") {
				t.Errorf("an accept for UDP 547 with no interface: %s", strings.TrimSpace(line))
			}
		}
	}
	if n == 0 {
		t.Errorf("no accept for UDP 547 at all, so the relay's replies cannot arrive:\n%s", nftList(t, l.b.NS))
	}

	// Forged, from the DMZ and from the clients' side. Nothing reaches the relay.
	l.lan.IP("-6", "addr", "add", "2001:db8:1::50/64", "dev", "c0", "nodad")
	forged := relayReplyBytes(0, ll, "lan0", pd{"2001:db8:80::", 48})
	sendUDP6(t, oth, "2001:db8:5::2", "2001:db8:5::1", forged)
	sendUDP6(t, l.lan, "2001:db8:1::50", "2001:db8:1::1", forged)
	time.Sleep(2 * time.Second)
	if s := st(); num(s["dropped-wrong-interface"]) != 0 || num(s["dropped-unknown-server"]) != 0 || num(s["replies"]) != 0 {
		t.Errorf("a forged reply got through the firewall to the relay: %v", s)
	}
	if r := routes(); r != "" {
		t.Errorf("a forged reply installed routes:\n%s", r)
	}

	// The control: the same kind of reply from the upstream zone is taken and routed.
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:81::", 48}))
	eventually(t, 10*time.Second, "the upstream's reply to give its route", func() bool {
		return strings.Contains(routes(), "2001:db8:81::/48 via "+ll)
	})

	// Scope moved: the DMZ is now the upstream, and its reply is taken, the LAN's still not.
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-relay", r6, obj{"upstream-interface": "dmz0"})
	x.apply()
	eventually(t, 40*time.Second, "the relay to restart with dmz0", func() bool { return st()["link-address"] == "2001:db8:1::1" })
	sendUDP6(t, oth, "2001:db8:5::2", "2001:db8:5::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:82::", 48}))
	eventually(t, 10*time.Second, "the DMZ's reply to give its route once it is the upstream", func() bool {
		return strings.Contains(routes(), "2001:db8:82::/48 via "+ll)
	})
	sendUDP6(t, l.lan, "2001:db8:1::50", "2001:db8:1::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:83::", 48}))
	time.Sleep(2 * time.Second)
	if strings.Contains(routes(), "2001:db8:83::") {
		t.Errorf("a reply from the clients' side installed a route:\n%s", routes())
	}
}

// T-DHCP6-13 (A-970): a delegation that came through a relay has no router the box can name (a relayed
// message never sets one), so its route waits, and stays waiting through a relayed Renew, and no route
// is made for it; the control is a delegation taken directly in the same minutes, which has its route by
// the client's link-local address. IPv6 only.
func TestDHCPv6RelayedDelegationStaysWaiting(t *testing.T) {
	l := pdLAN(t)
	l.lan.IP("-6", "addr", "add", "2001:db8:0:100::2/64", "dev", "c0", "nodad")
	router := settledLL(t, l.lan, "c0")
	relay := map[string]string{"link": "2001:db8:0:100::2", "peer": router}
	const direct, relayed = "00030001020000000c01", "00030001020000000c02"
	// The relay sends from a link-local address, as a relay on the client's own link may: only the fact
	// that the message is relayed keeps that address from becoming the delegation's router.
	via := map[string]any{"relay": relay, "src": router}

	dpfx, _ := delegate(t, l.lan, router, direct, 1, nil)
	rpfx, server := delegate(t, l.lan, router, relayed, 1, via)
	if dpfx == rpfx {
		t.Fatalf("both clients hold %s", dpfx)
	}
	eventually(t, 20*time.Second, "the direct delegation's route", func() bool {
		return strings.Contains(l.b.NS.IP("-6", "route", "show", dpfx), "via "+router+" dev lan0 proto dhcp")
	})
	eventually(t, 20*time.Second, "the relayed delegation to be in the active leases", func() bool { return l.activePrefix(rpfx) != nil })
	waiting := func() {
		t.Helper()
		r := l.activePrefix(rpfx)
		if r == nil || !strings.HasPrefix(fmt.Sprint(r["route-state"]), "waiting") {
			t.Errorf("the relayed delegation's route state: %v", r)
		}
		if got := l.b.NS.IP("-6", "route", "show", rpfx); got != "" {
			t.Errorf("a route for the relayed delegation:\n%s", got)
		}
		if st := fmt.Sprint(l.b.Status("/ipv6/dhcp-server", "lan6")["delegations"]); !strings.Contains(st, rpfx+" to an unknown router: waiting") {
			t.Errorf("the server's status doesn't say the relayed delegation waits: %s", st)
		}
	}
	waiting()
	if r := l.activePrefix(dpfx); r == nil || !strings.HasPrefix(fmt.Sprint(r["route-state"]), "installed via "+router) {
		t.Errorf("the direct delegation's state: %v", r)
	}

	// A relayed Renew, which Kea answers, does not give it a router either.
	before := l.keaStat(t, 6, "pkt6-renew-received")
	a := map[string]any{"mode": "renew", "iface": "c0", "duid": relayed, "iaid": 1, "prefix": rpfx, "server": server, "wait": 3}
	for k, v := range via {
		a[k] = v
	}
	res := dhcp6(t, l.lan, a)
	if p := prefixesOf(msgAt(res, "reply")); len(p) != 1 || p[0] != rpfx || l.keaStat(t, 6, "pkt6-renew-received") != before+1 {
		t.Fatalf("the relayed Renew was not answered by Kea: %v", res)
	}
	time.Sleep(2 * time.Second)
	waiting()
}
