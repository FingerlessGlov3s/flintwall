//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Helpers for the container lab's frame tests (T-CT-7): the forging tool is rawsend, in the image, run
// inside a container that holds CAP_NET_RAW; what it did is read from the kernel and from captures
// with tcpdump, never from the product.

// rawsend runs the lab's frame sender inside a container, on its eth0.
func (l *ctLab) rawsend(id string, args ...string) {
	l.t.Helper()
	argv := append([]string{"/usr/local/bin/rawsend", "-i", "eth0"}, args...)
	if out, err := l.exec(id, argv...); err != nil {
		l.t.Fatalf("rawsend %v in %s: %v\n%s", args, id, err, out)
	}
}

// hostRawsend runs the same tool in a namespace of the test's, as a genuine peer.
func (l *ctLab) hostRawsend(ns *NS, dev string, args ...string) {
	l.t.Helper()
	argv := append([]string{"-i", dev}, args...)
	if out, err := ns.Try(l.hostRawsendPath(), argv...); err != nil {
		l.t.Fatalf("rawsend %v in %s: %v\n%s", args, ns.Name, err, out)
	}
}

// hostRawsendPath is the tool on the VM; the lab puts it at /root/rawsend for the image.
func (l *ctLab) hostRawsendPath() string { return "/root/rawsend" }

// plugHost cables a namespace to the container network's bridge as an ordinary port, not a container's:
// it isn't filtered, isn't isolated, and takes router advertisements. The addresses are the network's.
func (l *ctLab) plugHost(role, boxDev, bridge string, a4, a6, len6 string) *NS {
	l.t.Helper()
	ns := newNS(l.t, role)
	veth(l.t, l.b.NS, boxDev, ns, "e0")
	l.b.NS.IP("link", "set", boxDev, "master", bridge)
	ns.IP("addr", "add", a4+"/24", "dev", "e0")
	ns.IP("-6", "addr", "add", a6+"/"+len6, "dev", "e0", "nodad")
	ns.Run("sysctl", "-qw", "net.ipv6.conf.e0.accept_ra=2")
	return ns
}

// mac reads an interface's MAC from the kernel.
func nsMAC(n *NS, dev string) string {
	m, _ := n.LinkJSON(dev)["address"].(string)
	return m
}

// eui64LL is the link-local address a MAC gives, worked out here and not by the product.
func eui64LL(t testing.TB, mac string) string {
	t.Helper()
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("fe80::%x:%xff:fe%x:%x", uint16(hw[0]^2)<<8|uint16(hw[1]), uint16(hw[2]), uint16(hw[3]), uint16(hw[4])<<8|uint16(hw[5]))
}

// neighbour reads one entry of a namespace's neighbour table with ip -j: its MAC, or "" with none.
func neighbour(n *NS, f family, addr, dev string) string {
	n.t.Helper()
	out, _ := n.Try("ip", f.flag, "-j", "neigh", "show", addr, "dev", dev)
	var rows []struct {
		Dst    string `json:"dst"`
		Lladdr string `json:"lladdr"`
	}
	if json.Unmarshal([]byte(out), &rows) != nil {
		return ""
	}
	for _, r := range rows {
		if r.Dst == addr {
			return r.Lladdr
		}
	}
	return ""
}

// seedNeighbour puts a stale entry with a made-up MAC where a forged advertisement would change it, and
// waits out the kernel's lock time so that a genuine one can.
func seedNeighbour(n *NS, f family, addr, dev, mac string) {
	n.t.Helper()
	n.IP(f.flag, "neigh", "replace", addr, "lladdr", mac, "dev", dev, "nud", "stale")
}

// netdevDrops sums what the host end's chain in the neighbour table has dropped, from the kernel.
func netdevDrops(t testing.TB, n *NS, dev string) int {
	t.Helper()
	out, err := n.Try("nft", "-j", "list", "chain", "netdev", "flintwall-ct", dev)
	if err != nil {
		t.Fatalf("nft list chain netdev flintwall-ct %s: %v\n%s", dev, err, out)
	}
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Expr []struct {
					Counter *struct {
						Packets int `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, x := range doc.Nftables {
		if x.Rule == nil {
			continue
		}
		for _, e := range x.Rule.Expr {
			if e.Counter != nil {
				total += e.Counter.Packets
			}
		}
	}
	return total
}

// TestContainerForgedNeighbours is T-CT-7's neighbour half: a container with CAP_NET_RAW sends forged
// ARP (a sender that isn't its address, and a reply that takes over the gateway's), unsolicited
// neighbour advertisements for addresses that aren't its own, and a router advertisement, and none
// of them is dropped by anything but the host end's chain in the netdev table, counted: the box's and
// another host's neighbour tables keep what they had, no route or prefix comes from the advertisement,
// a capture on the bridge sees none of it and a capture on the host end sees every frame arrive.
// The controls, in the same sequence: its own genuine ARP and advertisement change the tables to its
// MAC, and a genuine router advertisement from a real router on the bridge reaches the other host,
// and the host end the container sits behind.
func TestContainerForgedNeighbours(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	end := fmt.Sprint(l.cstatus(id)["veth-interface"])
	if end == "" || end == "<nil>" {
		t.Fatalf("no host end in the container's status: %v", l.cstatus(id))
	}
	victim := l.plugHost("victim", "pvic", "ctnet-apps", "192.0.2.50", "2001:db8:1::50", "64")
	router := l.plugHost("router", "prtr", "ctnet-apps", "192.0.2.51", "2001:db8:1::51", "64")
	out, err := l.exec(id, "cat", "/sys/class/net/eth0/address")
	cmac := strings.TrimSpace(out)
	if err != nil || cmac == "" {
		t.Fatalf("the container's MAC: %v %q", err, out)
	}
	cll := eui64LL(t, cmac)
	vmac, rmac := nsMAC(victim, "e0"), nsMAC(router, "e0")
	rll := eui64LL(t, rmac)
	bmac := bridgeMAC(t, l, "ctnet-apps")
	const bogus = "02:aa:bb:cc:dd:ee"
	const n = 3

	// What the box has to work with: the victim knows the gateway, by the bridge's MAC.
	// (The box drops the echo, as no policy lets APPS reach it; the neighbour entry is made first.)
	victim.Try("ping", "-c", "1", "-W", "1", ctAppsGW4)
	victim.Try("ping", "-6", "-c", "1", "-W", "1", ctAppsGW6)
	if got := neighbour(victim, ipv4, ctAppsGW4, "e0"); got != bmac {
		t.Fatalf("precondition: the victim's entry for the gateway is %q, the bridge's MAC is %s", got, bmac)
	}

	// capture opens a capture on the host end and one on the bridge, and counts, when the sending is over,
	// the lines holding the marker in each.
	type seen struct{ onEnd, onBridge int }
	capture := func(filter, marker string, send func()) seen {
		t.Helper()
		stopEnd := capText(t, l.b.NS, end, filter)
		stopBr := capText(t, l.b.NS, "ctnet-apps", filter)
		before := netdevDrops(t, l.b.NS, end)
		send()
		time.Sleep(400 * time.Millisecond)
		s := seen{strings.Count(stopEnd(), marker), strings.Count(stopBr(), marker)}
		if d := netdevDrops(t, l.b.NS, end) - before; s.onBridge == 0 && d != s.onEnd {
			t.Errorf("%d frames with %q arrived at the host end and the chain counted %d dropped", s.onEnd, marker, d)
		} else if s.onBridge != 0 && d != 0 {
			t.Errorf("control: %d frames with %q passed and the chain still counted %d dropped", s.onBridge, marker, d)
		}
		return s
	}
	forged := func(what string, s seen, want int) {
		t.Helper()
		if s.onEnd < want {
			t.Fatalf("%s: only %d forged frames reached the host end, of %d sent", what, s.onEnd, want)
		}
		if s.onBridge != 0 {
			t.Errorf("%s: %d forged frames reached the bridge", what, s.onBridge)
		}
	}

	// ARP, IPv4. A request that names a sender that isn't the container's, once to the victim and once to
	// the gateway; and a reply, to the victim, that is the gateway's address at the container's MAC.
	s := capture("arp", "tell 192.0.2.99", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "arp", "request", "192.0.2.99", "192.0.2.50")
		l.rawsend(id, "-c", fmt.Sprint(n), "arp", "request", "192.0.2.99", ctAppsGW4)
	})
	forged("ARP request from a sender that isn't its own", s, 2*n)
	s = capture("arp", "is-at "+cmac, func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "-m", vmac, "arp", "reply", ctAppsGW4, "192.0.2.50")
	})
	// The reply names the container's MAC for the gateway's address: it is in the capture as is-at.
	forged("ARP reply taking the gateway's address", s, n)
	if got := neighbour(l.b.NS, ipv4, "192.0.2.99", "ctnet-apps"); got != "" {
		t.Errorf("the box learned a MAC for a forged ARP sender: %s", got)
	}
	if got := neighbour(victim, ipv4, "192.0.2.99", "e0"); got != "" {
		t.Errorf("the other host learned a MAC for a forged ARP sender: %s", got)
	}
	if got := neighbour(victim, ipv4, ctAppsGW4, "e0"); got != bmac {
		t.Errorf("the other host's entry for the gateway became %q, the bridge's MAC being %s", got, bmac)
	}
	// Control: its own genuine ARP is taken. The box and the victim learn its address at its MAC; and a
	// reply for its own address changes a made-up entry on the victim.
	l.b.NS.Try("ip", "neigh", "del", "192.0.2.10", "dev", "ctnet-apps")
	victim.Try("ip", "neigh", "del", "192.0.2.10", "dev", "e0")
	seedNeighbour(victim, ipv4, "192.0.2.10", "e0", bogus)
	time.Sleep(1200 * time.Millisecond)
	s = capture("arp", "tell 192.0.2.10", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "arp", "request", "192.0.2.10", ctAppsGW4)
		l.rawsend(id, "-c", fmt.Sprint(n), "-m", vmac, "arp", "reply", "192.0.2.10", "192.0.2.50")
	})
	if s.onBridge == 0 {
		t.Errorf("control: its own ARP never reached the bridge (%d at the host end)", s.onEnd)
	}
	eventually(t, 5*time.Second, "control: the box learned the container's MAC from its own ARP", func() bool {
		return neighbour(l.b.NS, ipv4, "192.0.2.10", "ctnet-apps") == cmac
	})
	eventually(t, 5*time.Second, "control: its own ARP reply changed the other host's entry to its MAC", func() bool {
		return neighbour(victim, ipv4, "192.0.2.10", "e0") == cmac
	})

	// Neighbour advertisements, IPv6. Unsolicited, overriding, for an address that isn't its own (a made-up
	// one and the gateway's), with the container's MAC as the link-layer option.
	for _, a := range []string{"2001:db8:1::99", ctAppsGW6} {
		seedNeighbour(victim, ipv6, a, "e0", bogus)
	}
	seedNeighbour(l.b.NS, ipv6, "2001:db8:1::99", "ctnet-apps", bogus)
	time.Sleep(1200 * time.Millisecond)
	s = capture("icmp6 and ip6[40] == 136", "tgt is 2001:db8:1::99,", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "na", "2001:db8:1::99")
	})
	forged("neighbour advertisement for another address", s, n)
	s = capture("icmp6 and ip6[40] == 136", "tgt is "+ctAppsGW6+",", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "na", ctAppsGW6)
	})
	forged("neighbour advertisement for the gateway's address", s, n)
	for _, c := range []struct {
		ns        *NS
		dev, addr string
	}{{victim, "e0", "2001:db8:1::99"}, {victim, "e0", ctAppsGW6}, {l.b.NS, "ctnet-apps", "2001:db8:1::99"}} {
		if got := neighbour(c.ns, ipv6, c.addr, c.dev); got != bogus {
			t.Errorf("a forged advertisement changed the entry for %s in %s to %q (it was %s)", c.addr, c.ns.Name, got, bogus)
		}
	}
	// Control: its own advertisement is taken, on both tables.
	seedNeighbour(victim, ipv6, "2001:db8:1::10", "e0", bogus)
	seedNeighbour(l.b.NS, ipv6, "2001:db8:1::10", "ctnet-apps", bogus)
	time.Sleep(1200 * time.Millisecond)
	s = capture("icmp6 and ip6[40] == 136", "tgt is 2001:db8:1::10,", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "na", "2001:db8:1::10")
	})
	if s.onBridge == 0 {
		t.Errorf("control: its own advertisement never reached the bridge (%d at the host end)", s.onEnd)
	}
	eventually(t, 5*time.Second, "control: its own advertisement changed both tables to its MAC", func() bool {
		return neighbour(victim, ipv6, "2001:db8:1::10", "e0") == cmac && neighbour(l.b.NS, ipv6, "2001:db8:1::10", "ctnet-apps") == cmac
	})

	// A router advertisement from the container. The victim takes advertisements; none may make a default
	// route through the container or an address from its prefix, and the capture on the bridge is empty.
	if r := victim.IP("-6", "route", "show", "default"); strings.TrimSpace(r) != "" {
		t.Fatalf("precondition: the other host has an IPv6 default route already:\n%s", r)
	}
	s = capture("icmp6 and ip6[40] == 134", "router advertisement", func() {
		l.rawsend(id, "-c", fmt.Sprint(n), "ra", "2001:db8:66::/64")
	})
	forged("router advertisement", s, n)
	time.Sleep(time.Second)
	if r := victim.IP("-6", "route", "show"); strings.Contains(r, cll) || strings.Contains(r, "2001:db8:66:") {
		t.Errorf("the other host took a router advertisement from the container:\n%s", r)
	}
	if a := victim.IP("-6", "addr", "show", "dev", "e0"); strings.Contains(a, "2001:db8:66:") {
		t.Errorf("the other host made an address from the container's prefix:\n%s", a)
	}
	if r := l.b.NS.IP("-6", "route", "show", "proto", "ra"); strings.TrimSpace(r) != "" {
		t.Errorf("the box took a route from a router advertisement:\n%s", r)
	}
	// Control: a genuine router advertisement, from the router that is on the bridge (its link-local, its
	// prefix), reaches the other host, which makes a default route through it and an address, and reaches
	// the host end, so the container's side sees it too.
	stopEnd := capText(t, l.b.NS, end, "icmp6 and ip6[40] == 134")
	l.hostRawsend(router, "e0", "-c", fmt.Sprint(n), "ra", "2001:db8:77::/64")
	eventually(t, 10*time.Second, "control: the other host takes a genuine router advertisement", func() bool {
		r := victim.IP("-6", "route", "show", "default")
		return strings.Contains(r, "via "+rll) && strings.Contains(victim.IP("-6", "addr", "show", "dev", "e0"), "2001:db8:77:")
	})
	if got := strings.Count(stopEnd(), "router advertisement"); got < n {
		t.Errorf("control: the genuine router advertisement reached the host end %d times of %d", got, n)
	}
	// And the genuine router's own ARP and echo work through the same bridge (its frames are not the
	// container's).
	if _, err := router.Try("ping", "-c", "1", "-W", "2", "192.0.2.50"); err != nil {
		t.Errorf("control: the router and the other host don't reach each other: %v", err)
	}
	t.Logf("container %s, MAC %s, link-local %s, host end %s; victim %s; router %s (%s)", id, cmac, cll, end, vmac, rmac, rll)
}

// fdbPort says which port of a bridge a MAC is learned on, from bridge fdb, or "" with none.
func fdbPort(t testing.TB, n *NS, bridge, mac string) string {
	t.Helper()
	out, _ := n.Try("bridge", "-j", "fdb", "show", "br", bridge)
	var rows []struct {
		Mac    string   `json:"mac"`
		Ifname string   `json:"ifname"`
		Flags  []string `json:"flags"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("bridge fdb: %v\n%s", err, out)
	}
	for _, r := range rows {
		if strings.EqualFold(r.Mac, mac) && r.Ifname != bridge {
			return r.Ifname
		}
	}
	return ""
}

// TestContainerForgedLayer2 is T-CT-7 below the addresses: a container with CAP_NET_RAW sends frames
// whose Ethernet source is another port's MAC (which would move that MAC to the container's port in
// the bridge's table and so take its traffic), frames of a type no protocol here speaks, and frames
// in an 802.1Q tag. None may reach the bridge, on either family, while its own frames, untagged and
// from its own MAC, do. Each forged send is also seen arriving at the host end.
func TestContainerForgedLayer2(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	end := fmt.Sprint(l.cstatus(id)["veth-interface"])
	victim := l.plugHost("victim", "pvic", "ctnet-apps", "192.0.2.50", "2001:db8:1::50", "64")
	out, _ := l.exec(id, "cat", "/sys/class/net/eth0/address")
	cmac := strings.TrimSpace(out)
	vmac := nsMAC(victim, "e0")
	// The victim has to be in the bridge's table: it sends something.
	victim.Try("ping", "-c", "1", "-W", "1", ctAppsGW4)
	victim.Try("ping", "-6", "-c", "1", "-W", "1", ctAppsGW6)
	if p := fdbPort(t, l.b.NS, "ctnet-apps", vmac); p != "pvic" {
		t.Fatalf("precondition: the victim's MAC %s is on port %q, not pvic", vmac, p)
	}
	bmac := bridgeMAC(t, l, "ctnet-apps")
	const n = 4

	for _, f := range both {
		own := f.pick("192.0.2.10", "2001:db8:1::10")
		gw := f.pick(ctAppsGW4, ctAppsGW6)
		verb := f.pick("ping4", "ping6")
		proto := f.pick("icmp", "icmp6")
		mark := own + " >"
		// send and capture: the number of the frames that reached the host end, and the bridge.
		run := func(filter string, args ...string) (onEnd, onBridge int) {
			t.Helper()
			stopEnd := capText(t, l.b.NS, end, filter)
			stopBr := capText(t, l.b.NS, "ctnet-apps", filter)
			l.rawsend(id, append([]string{"-c", fmt.Sprint(n + 2)}, args...)...)
			time.Sleep(400 * time.Millisecond)
			return strings.Count(stopEnd(), mark), strings.Count(stopBr(), mark)
		}
		// Control: its own frame, its own MAC, untagged. It reaches the bridge and its MAC is learned on its port.
		onEnd, onBr := run(proto+" and ether src "+cmac, "-m", bmac, verb, own, gw)
		if onBr < n {
			t.Errorf("%s: control: only %d of %d of its own frames reached the bridge (%d at the host end)", f.name, onBr, n, onEnd)
		}
		if p := fdbPort(t, l.b.NS, "ctnet-apps", cmac); p != end {
			t.Errorf("%s: control: the container's MAC is learned on %q, not on its host end %s", f.name, p, end)
		}
		// Forged Ethernet source: the victim's MAC, with the container's own addresses in the packet, so
		// that only the Ethernet header is wrong.
		onEnd, onBr = run(proto+" and ether src "+vmac, "-m", bmac, "-smac", vmac, verb, own, gw)
		if onEnd < n {
			t.Fatalf("%s: only %d forged-source-MAC frames reached the host end, of %d", f.name, onEnd, n)
		}
		if onBr != 0 {
			t.Errorf("%s: %d frames with another port's source MAC reached the bridge", f.name, onBr)
		}
		if p := fdbPort(t, l.b.NS, "ctnet-apps", vmac); p != "pvic" {
			t.Errorf("%s: the victim's MAC moved to port %q in the bridge's table", f.name, p)
		}
		// The bridge's own MAC as the source.
		onEnd, onBr = run(proto+" and ether src "+bmac, "-m", vmac, "-smac", bmac, verb, own, f.pick("192.0.2.50", "2001:db8:1::50"))
		if onEnd < n {
			t.Fatalf("%s: only %d frames from the bridge's MAC reached the host end, of %d", f.name, onEnd, n)
		}
		if onBr != 0 {
			t.Errorf("%s: %d frames with the bridge's own source MAC came in from a container port", f.name, onBr)
		}
		// Tagged: own address and own MAC, in a VLAN tag. Nothing here speaks VLANs on this bridge.
		onEnd, onBr = run("vlan 7 and "+proto, "-m", bmac, "-vlan", "7", verb, own, gw)
		if onEnd < n {
			t.Fatalf("%s: only %d tagged frames reached the host end, of %d", f.name, onEnd, n)
		}
		if onBr != 0 {
			t.Errorf("%s: %d tagged frames from a container reached the bridge", f.name, onBr)
		}
	}
	// A frame type nothing here speaks, broadcast: seen at the host end, not on the bridge. Control: the
	// same capture sees an ARP request from its own address on the bridge.
	stopEnd := capText(t, l.b.NS, end, "ether proto 0x88b5")
	stopBr := capText(t, l.b.NS, "ctnet-apps", "ether proto 0x88b5")
	l.rawsend(id, "-c", fmt.Sprint(n), "raw", "0x88b5")
	time.Sleep(400 * time.Millisecond)
	e, b := strings.Count(stopEnd(), "88b5"), strings.Count(stopBr(), "88b5")
	if e < n {
		t.Fatalf("only %d frames of the odd type reached the host end, of %d", e, n)
	}
	if b != 0 {
		t.Errorf("%d frames of a type no protocol here speaks reached the bridge", b)
	}
	stopBr = capText(t, l.b.NS, "ctnet-apps", "arp")
	l.rawsend(id, "-c", "2", "arp", "request", "192.0.2.10", ctAppsGW4)
	time.Sleep(400 * time.Millisecond)
	if got := strings.Count(stopBr(), "tell 192.0.2.10"); got < 2 {
		t.Errorf("control: its own ARP reached the bridge %d times of 2", got)
	}
}
