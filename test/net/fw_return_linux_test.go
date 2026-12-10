//go:build linux

package nettest

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// returnLab is spike 13's topology, with the real product: two WANs on one simulated internet, each
// filtering sources as an ISP would, so a reply on the wrong WAN really fails. The client is behind
// a gateway, on neither WAN's subnet, so nothing passes by being on-link.
//
//	lan --lan0--\            /--wan1-- isp (default route, and a far client)
//	             box
//	srv --dmz0--/            \--wan2-- isp
type returnLab struct {
	b        *Box
	isp      *NS
	lan, srv *fwHost
	far      map[int]string
	pub      map[int]string
}

func (l *returnLab) wanAddr(f family, n int) string {
	return f.pick(fmt.Sprintf("198.51.100.%d", n*16+1), fmt.Sprintf("2001:db8:%x::1", 0xa0+n))
}

func (l *returnLab) ispAddr(f family, n int) string {
	return f.pick(fmt.Sprintf("198.51.100.%d", n*16+2), fmt.Sprintf("2001:db8:%x::2", 0xa0+n))
}

func wanNet(f family, n int) string {
	return f.pick(fmt.Sprintf("198.51.100.%d/28", n*16), fmt.Sprintf("2001:db8:%x::/48", 0xa0+n))
}

func newReturnLab(t *testing.T) *returnLab {
	t.Helper()
	b := newFWBox(t, "fw")
	isp := newNS(t, "isp")
	isp.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	l := &returnLab{b: b, isp: isp, far: map[int]string{4: "203.0.113.9", 6: "2001:db8:ee::9"}, pub: map[int]string{4: "198.51.100.200", 6: "2001:db8:a2:5::5"}}
	for _, n := range []int{1, 2} {
		dev, peer := fmt.Sprintf("wan%d", n), fmt.Sprintf("n%d", n)
		veth(t, b.NS, dev, isp, peer)
		for _, f := range fams {
			isp.IP(f.flag, "addr", "add", l.ispAddr(f, n)+f.pick("/28", "/64"), "dev", peer)
		}
	}
	isp.IP("addr", "add", l.far[4]+"/32", "dev", "lo")
	isp.IP("-6", "addr", "add", l.far[6]+"/128", "dev", "lo")
	// The ISP routes each WAN's addresses to that WAN. The routed public host is on WAN2.
	for _, n := range []int{1, 2} {
		isp.IP("-6", "route", "add", fmt.Sprintf("2001:db8:%x::/48", 0xa0+n), "via", l.wanAddr(ipv6, n), "dev", fmt.Sprintf("n%d", n))
	}
	isp.IP("route", "add", l.pub[4]+"/32", "via", l.wanAddr(ipv4, 2), "dev", "n2")
	// The box's address on its LAN is reached by WAN2, for a reply with no WAN's address on it to choose by.
	isp.IP("route", "add", "10.1.0.1/32", "via", l.wanAddr(ipv4, 2), "dev", "n2")
	isp.IP("-6", "route", "add", "2001:db8:1001::1/128", "via", l.wanAddr(ipv6, 2), "dev", "n2")
	// Each ISP refuses sources that aren't its own, as a real one normally would.
	script := fmt.Sprintf(`table inet isp {
	chain in {
		type filter hook prerouting priority -300;
		iifname "n1" ip saddr != { 198.51.100.16/28, 169.254.0.0/16 } counter drop
		iifname "n2" ip saddr != { 198.51.100.32/28, 198.51.100.200/32, 203.0.113.128/26, 10.1.0.1/32, 169.254.0.0/16 } counter drop
		iifname "n1" ip6 saddr != { %s, fe80::/10 } counter drop
		iifname "n2" ip6 saddr != { %s, 2001:db8:1001::1/128, fe80::/10 } counter drop
	}
}
`, wanNet(ipv6, 1), wanNet(ipv6, 2))
	cmd := exec.Command("ip", "netns", "exec", isp.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the ISP's filter didn't load, so nothing here would mean anything: %v\n%s", err, out)
	}
	l.lan, l.srv = addHost(t, b, "lan0", 1), addHost(t, b, "dmz0", 6)
	b.NS.Run("sysctl", "-qw", "net.ipv6.conf.default.keep_addr_on_down=1")
	serveMany(t, isp, "far", []string{l.far[4], l.far[6]}, []int{8080}, nil)
	serveMany(t, l.srv.ns, "srv", []string{l.srv.addr4, l.srv.addr6}, []int{443, 5000}, nil)
	l.srv.ns.IP("addr", "add", l.pub[4]+"/32", "dev", "lo")
	l.srv.ns.IP("-6", "addr", "add", l.pub[6]+"/128", "dev", "lo")
	serveMany(t, l.srv.ns, "pubhost", []string{l.pub[4], l.pub[6]}, []int{443}, nil)
	b.Start()
	x := b.Begin()
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan1", "wan2"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	l.lan.addrRows(x)
	l.srv.addrRows(x)
	for _, f := range fams {
		for _, n := range []int{1, 2} {
			x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, l.wanAddr(f, n)+f.pick("/28", "/64"), fmt.Sprintf("wan%d", n)))
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{l.ispAddr(f, n)}, "distance": n})
		}
		x.Add(f.route(), obj{"dst-address": l.pub[f.v] + f.pick("/32", "/128"), "gateway": []string{l.srv.addr(f)}})
		// A port forward on each WAN at once, to one server.
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-zone": []string{"INTERNET"}, "dst-interface": "wan1", "protocol": []string{"tcp"}, "dst-port": []string{"8443"},
			"to-addresses": l.srv.addr(f), "to-ports": "443", "companion-accept": true, "companion-to": "DMZ", "name": "fwd1-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-zone": []string{"INTERNET"}, "dst-interface": "wan2", "protocol": []string{"tcp"}, "dst-port": []string{"8443"},
			"to-addresses": l.srv.addr(f), "to-ports": "443", "companion-accept": true, "companion-to": "DMZ", "name": "fwd2-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-zone": []string{"INTERNET"}, "dst-interface": "wan2", "protocol": []string{"udp"}, "dst-port": []string{"5353"},
			"to-addresses": l.srv.addr(f), "companion-accept": true, "companion-to": "DMZ", "name": "fwdu-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-zone": []string{"INTERNET"}, "src-address": []string{l.lan.addr(f) + f.pick("/32", "/128")}, "name": "out-" + f.name})
	}
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "DMZ", "dst-address": []string{l.pub[4], l.pub[6]}, "name": "routed"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "INTERNET", "name": "out"})
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"2222"}, "name": "own-tcp"})
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "self", "dst-service": []string{"ping"}, "name": "own-ping"})
	x.Add("/firewall/rule", obj{"from": "DMZ", "to": "INTERNET", "dst-address": []string{l.far[4], l.far[6]}, "name": "send"})
	x.Add("/ip/settings/interface", obj{"interface": "wan2"})
	x.Add("/ipv6/settings/interface", obj{"interface": "wan2"})
	x.apply()
	// A TCP probe would retry past a neighbour still being found, and one UDP packet wouldn't.
	for _, f := range fams {
		for _, n := range []int{1, 2} {
			isp.Ping(l.wanAddr(f, n))
		}
	}
	return l
}

// fromFar connects from the far client, by its own address, so the reply has to route.
func (l *returnLab) fromFar(t *testing.T, f family, proto, addr string) string {
	t.Helper()
	return ask(t, l.isp, proto, addr, l.far[f.v], 0)
}

// T-RETURN-1. What's caught is what's captured on each link: replies only on the WAN they came in
// on, and answers from the right host. With return-path=routes it fails, so the test can detect it.
func TestReturnPathOnBothWANs(t *testing.T) {
	l := newReturnLab(t)
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			w1, w2 := l.wanAddr(f, 1), l.wanAddr(f, 2)
			// Both WANs at once, with two connections held by the same server.
			c1 := pcapCount(t, l.isp, "n1", "src host "+w2)
			c2 := pcapCount(t, l.isp, "n2", "src host "+w2)
			if got := l.fromFar(t, f, "tcp", joinPort(w1, 8443)); got != "srv" {
				t.Errorf("a port forward on WAN1: %q", got)
			}
			if got := l.fromFar(t, f, "tcp", joinPort(w2, 8443)); got != "srv" {
				t.Errorf("a port forward on WAN2, which has no default: %q", got)
			}
			if n := c1(); n != 0 {
				t.Errorf("%d packets from WAN2's address on WAN1", n)
			}
			if n := c2(); n == 0 {
				t.Error("no packets from WAN2's address on WAN2, so that port forward wasn't really answered there")
			}
			// Not only NAT: a routed public host behind WAN2.
			pub := l.pub[f.v]
			c1 = pcapCount(t, l.isp, "n1", "src host "+pub)
			c2 = pcapCount(t, l.isp, "n2", "src host "+pub)
			if got := l.fromFar(t, f, "tcp", joinPort(pub, 443)); got != "pubhost" {
				t.Errorf("TCP to a routed host behind WAN2: %q", got)
			}
			if !l.isp.pingFrom(l.far[f.v], pub) {
				t.Error("a ping to a routed host behind WAN2 wasn't answered")
			}
			if n := c1(); n != 0 {
				t.Errorf("%d of the routed host's packets on WAN1", n)
			}
			if n := c2(); n == 0 {
				t.Error("none of the routed host's packets on WAN2")
			}
			// The router's own address on the second WAN: ping and TCP.
			serve(t, l.b.NS, "tcp", joinPort(w2, 2222), "box")
			c1 = pcapCount(t, l.isp, "n1", "src host "+w2)
			if got := l.fromFar(t, f, "tcp", joinPort(w2, 2222)); got != "box" {
				t.Errorf("TCP to the box on WAN2's address: %q", got)
			}
			if !l.isp.pingFrom(l.far[f.v], w2) {
				t.Error("a ping to the box on WAN2's address wasn't answered")
			}
			if n := c1(); n != 0 {
				t.Errorf("%d of the box's replies on WAN1", n)
			}
			// Status says where a connection is pinned, from the mark on it.
			rows := l.b.Rows("/rest/firewall/connection?dst-port=8443&from-zone=INTERNET")
			if len(rows) == 0 {
				t.Error("no pinned connection shows in the table")
			}
			for _, r := range rows {
				if strings.Contains(fmt.Sprint(r["dst-address"]), w2) && r["return-interface"] != "wan2" {
					t.Errorf("a connection on WAN2 says it's pinned to %v", r["return-interface"])
				}
			}
		})
	}
	// With the return path off, the port forward on WAN2 fails, so the checks above could fail.
	x := l.b.Begin()
	x.Set("/ip/settings/interface", "wan2", obj{"return-path": "routes"})
	x.Set("/ipv6/settings/interface", "wan2", obj{"return-path": "routes"})
	x.apply()
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		c1 := pcapCount(t, l.isp, "n1", "src host "+l.wanAddr(f, 2))
		if got := l.fromFar(t, f, "tcp", joinPort(l.wanAddr(f, 2), 8443)); got != "" {
			t.Errorf("%s: with return-path=routes it was answered anyway, by %q, so this can't detect anything", f.name, got)
		}
		if n := c1(); n == 0 {
			t.Errorf("%s: with return-path=routes, the reply should leave by WAN1 with WAN2's address, and none did", f.name)
		}
	}
}

// T-RETURN-1's WireGuard half. WireGuard answers IPv4 by the interface a packet came in on, and IPv6
// needs the return path, so IPv6 is where this can fail.
func TestWireGuardOnTheSecondWAN(t *testing.T) {
	l := newReturnLab(t)
	hubPriv, hubPub, peerPriv, peerPub := wgKeys(t), "", wgKeys(t), ""
	hubPub, peerPub = wgPub(t, hubPriv), wgPub(t, peerPriv)
	x := l.b.Begin()
	tun := x.Add("/interface/wireguard", obj{"name": "wg0", "private-key": hubPriv, "listen-port": 51820, "allow-from": []string{"INTERNET"}})
	x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": peerPub, "name": "far", "allowed-address": []string{"10.77.0.2/32", "fd77::2/128"}})
	x.Add("/ip/address", obj{"address": "10.77.0.1/24", "interface": "wg0"})
	x.Add("/ipv6/address", obj{"address": "fd77::1/64", "interface": "wg0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "TUN", "interfaces": []string{"wg0"}})
	x.Add("/firewall/rule", obj{"from": "TUN", "to": "self", "dst-service": []string{"ping"}})
	x.apply()
	l.isp.Run("ip", "link", "add", "wg1", "type", "wireguard")
	for _, f := range fams {
		ep := joinPort(l.wanAddr(f, 2), 51820)
		l.isp.Run("sh", "-c", fmt.Sprintf("echo %s > /tmp/fwk; wg set wg1 private-key /tmp/fwk listen-port 40000 peer %s allowed-ips 10.77.0.0/24,fd77::/64 endpoint %s persistent-keepalive 1; rm -f /tmp/fwk", peerPriv, hubPub, ep))
		if f.v == 4 {
			l.isp.IP("addr", "add", "10.77.0.2/24", "dev", "wg1")
			l.isp.IP("-6", "addr", "add", "fd77::2/64", "dev", "wg1", "nodad")
			l.isp.IP("link", "set", "wg1", "up")
		}
		eventually(t, 15*time.Second, "the tunnel to WAN2's address comes up, "+f.name, func() bool {
			return l.isp.Ping("10.77.0.1") && l.isp.Ping("fd77::1")
		})
	}
	// allow-from is what lets it in: with it gone, nothing new can come up.
	x = l.b.Begin()
	x.Set("/interface/wireguard", tun, obj{"allow-from": []string{}})
	r := x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("clearing allow-from: %s", r)
	}
	if strings.Contains(chainText(t, l.b.NS, "pair_INTERNET.self"), "dport 51820") {
		t.Error("allow-from gone, and the listener's row stayed")
	}
}

func wgKeys(t testing.TB) string {
	t.Helper()
	out, err := exec.Command("wg", "genkey").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func wgPub(t testing.TB, priv string) string {
	t.Helper()
	cmd := exec.Command("wg", "pubkey")
	cmd.Stdin = bytes.NewReader([]byte(priv))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// T-RETURN-2: stop a WAN while a server keeps sending. Nothing leaks out the other WAN, and
// return-dropped counts it. With the blackhole gone too, the leak shows. When the WAN returns, its
// table, gateway and IPv6 addresses are back, with no commit.
func TestReturnPathWhenAWANDies(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newReturnLab(t)
			pub := l.pub[f.v]
			// A connection from far to the routed host, pinned to WAN2, and a host that keeps
			// sending what it would send on it.
			sender := func(what string) int {
				t.Helper()
				// The flow is real, so the mark is there: a server holding a long connection open.
				stopSrv := serveStream(t, l.srv.ns, joinPort(pub, 6001))
				defer stopSrv()
				stopCli := connectAndWait(t, l.isp, l.far[f.v], joinPort(pub, 6001))
				defer stopCli()
				time.Sleep(700 * time.Millisecond)
				if rows := ctEntries(l.b.NS, f, "dport=6001"); len(rows) == 0 {
					t.Fatalf("%s: no connection to test with", what)
				}
				count := pcapCount(t, l.isp, "n1", "src host "+pub)
				l.b.NS.IP("link", "set", "wan2", "down")
				time.Sleep(3 * time.Second)
				n := count()
				l.b.NS.IP("link", "set", "wan2", "up")
				return n
			}
			before := nftCounter(t, l.b.NS, "return_dropped_wan2")
			if n := sender("with its blackhole"); n != 0 {
				t.Errorf("%d packets left by WAN1 after WAN2 died", n)
			}
			dropped := nftCounter(t, l.b.NS, "return_dropped_wan2") - before
			t.Logf("return-dropped counted %d", dropped)
			if dropped == 0 {
				t.Error("return-dropped didn't count what its table dropped")
			}
			// It only goes up, and more may be arriving, so status is read between two readings of the kernel.
			low := nftCounter(t, l.b.NS, "return_dropped_wan2")
			got := num(l.b.Status(f.pick("/ip/settings/interface", "/ipv6/settings/interface"), "wan2")["return-dropped"])
			if high := nftCounter(t, l.b.NS, "return_dropped_wan2"); got < low || got > high {
				t.Errorf("status says %d dropped, and the kernel's counter says %d, then %d", got, low, high)
			}
			// It comes back: table, gateway and addresses, with no commit.
			rev := l.b.revisions()
			eventually(t, 20*time.Second, "WAN2's table has its gateway back", func() bool {
				return strings.Contains(l.b.NS.IP(f.flag, "route", "show", "table", "all"), "default via "+l.ispAddr(f, 2)+" dev wan2")
			})
			eventually(t, 20*time.Second, "a new port forward on WAN2 works again", func() bool {
				return l.fromFar(t, f, "tcp", joinPort(l.wanAddr(f, 2), 8443)) == "srv"
			})
			if got := l.b.revisions(); got != rev {
				t.Errorf("returning took a commit: %d to %d", rev, got)
			}
			if f.v == 6 {
				if !strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "wan2"), l.wanAddr(f, 2)) {
					t.Error("WAN2's IPv6 address didn't come back")
				}
			}
			// With the blackhole gone, and nothing to restore it, the leak shows.
			table := managedTable(t, l.b, "return-wan2-"+f.name)
			if table == "" {
				t.Fatal("no managed table")
			}
			l.b.Kill()
			l.b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", table, "metric", "4294967295")
			if n := sender("with its blackhole gone"); n == 0 {
				t.Error("with the blackhole gone nothing leaked, so the 0 above says nothing")
			} else {
				t.Logf("with the blackhole gone, %d packets leaked", n)
			}
		})
	}
}

// TestHelperStream holds a connection and keeps sending on it, as a server would.
func TestHelperStream(t *testing.T) {
	addr := envOrSkip(t, "FLINTWALL_STREAM")
	serveStreamHere(addr)
}

// T-RETURN-3: through flow offload, confirmed offloaded by the connection table. ICMP errors belonging
// to a connection follow it. A connection started on the LAN gets no mark, and follows routes.
func TestReturnPathThroughOffload(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newReturnLab(t)
			x := l.b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
			x.Add("/firewall/policy", obj{"from": "INTERNET", "to": "DMZ", "offload": true})
			x.apply()
			// A big transfer from the server, through the port forward on WAN2, from a far client.
			stopSrv := serveBulk(t, l.srv.ns, joinPort(l.srv.addr(f), 6000), 80000000)
			defer stopSrv()
			x = l.b.Begin()
			x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-zone": []string{"INTERNET"}, "dst-interface": "wan2", "protocol": []string{"tcp"}, "dst-port": []string{"6000"},
				"to-addresses": l.srv.addr(f), "companion-accept": true, "companion-to": "DMZ", "name": "bulk-" + f.name})
			x.apply()
			c1 := pcapCount(t, l.isp, "n1", "src host "+l.wanAddr(f, 2))
			done := make(chan int64, 1)
			go func() { done <- fetchBulk(t, l.isp, l.far[f.v], joinPort(l.wanAddr(f, 2), 6000)) }()
			offloaded := false
			deadline := time.Now().Add(15 * time.Second)
			for !offloaded && time.Now().Before(deadline) {
				for _, r := range ctEntries(l.b.NS, f, "dport=6000") {
					if strings.Contains(r, "OFFLOAD") {
						offloaded = true
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
			got := <-done
			t.Logf("%s: %d bytes through it, offloaded=%v", f.name, got, offloaded)
			if !offloaded {
				t.Errorf("%s: the connection table never showed it offloaded", f.name)
			}
			if got < 10000000 {
				t.Errorf("%s: only %d bytes reached the client", f.name, got)
			}
			if n := c1(); n != 0 {
				t.Errorf("%s: %d offloaded packets left by WAN1", f.name, n)
			}
		})
	}
}

// ICMP errors: one a server sends for a connection in by WAN2, one the box itself sends for it.
func TestICMPErrorsFollowTheConnection(t *testing.T) {
	l := newReturnLab(t)
	for _, f := range fams {
		// Nothing listens on 5353, so the server answers port unreachable.
		c1 := pcapCount(t, l.isp, "n1", f.pick("icmp", "icmp6 and ip6[40] < 128"))
		c2 := capText(t, l.isp, "n2", f.pick("icmp", "icmp6 and ip6[40] < 128"))
		ask(t, l.isp, "udp", joinPort(l.wanAddr(f, 2), 5353), l.far[f.v], 0)
		time.Sleep(300 * time.Millisecond)
		if n := c1(); n != 0 {
			t.Errorf("%s: %d ICMP errors on WAN1", f.name, n)
		}
		if text := c2(); !strings.Contains(strings.ToLower(text), "unreachable") {
			t.Errorf("%s: the server's port unreachable didn't come back by WAN2:\n%s", f.name, text)
		}
	}
	// One the box makes itself: too big for a smaller link past it, for a connection in by WAN2.
	for _, f := range fams {
		l.b.NS.IP("link", "set", "dmz0", "mtu", "1280")
		c1 := pcapCount(t, l.isp, "n1", f.pick("icmp", "icmp6 and ip6[40] < 128"))
		c2 := capText(t, l.isp, "n2", f.pick("icmp", "icmp6 and ip6[40] < 128"))
		bigPing(l.isp, f, l.far[f.v], l.pub[f.v], 1400)
		time.Sleep(300 * time.Millisecond)
		text := c2()
		if n := c1(); n != 0 {
			t.Errorf("%s: %d of the box's errors left by WAN1", f.name, n)
		}
		if !strings.Contains(strings.ToLower(text), f.pick("need to frag", "too big")) {
			t.Errorf("%s: the box's error for a connection in by WAN2 didn't leave by WAN2:\n%s", f.name, text)
		}
		if !strings.Contains(text, l.wanAddr(f, 2)+" > "+l.far[f.v]) {
			t.Errorf("%s: the box's error should come from WAN2's own address, or that ISP drops it:\n%s", f.name, text)
		}
		l.b.NS.IP("link", "set", "dmz0", "mtu", "1500")
	}
}

func bigPing(n *NS, f family, src, dst string, size int) {
	args := []string{"-c", "2", "-W", "1", "-I", src, "-s", strconv.Itoa(size), "-M", "do", dst}
	if f.v == 6 {
		args = append([]string{"-6"}, args...)
	}
	n.Try("ping", args...)
}

// The box's own reply goes back by the WAN its connection came in on, when its source doesn't say which:
// here it's the box's LAN address, which no source rule knows, and main's default is the other WAN. It's
// the output chain's mark and its route lookup that move it, and WAN1's ISP refuses that source.
func TestBoxRepliesByTheWANTheyCameIn(t *testing.T) {
	l := newReturnLab(t)
	for _, f := range fams {
		gw := l.lan.gw(f)
		serve(t, l.b.NS, "tcp", joinPort(gw, 2222), "box")
		c1 := pcapCount(t, l.isp, "n1", "src host "+gw)
		c2 := pcapCount(t, l.isp, "n2", "src host "+gw)
		if got := l.fromFar(t, f, "tcp", joinPort(gw, 2222)); got != "box" {
			t.Errorf("%s: the box's LAN address, in by WAN2: %q", f.name, got)
		}
		if n := c1(); n != 0 {
			t.Errorf("%s: %d of the box's replies on WAN1", f.name, n)
		}
		if n := c2(); n == 0 {
			t.Errorf("%s: none of the box's replies on WAN2", f.name)
		}
	}
}

// A connection started on the LAN gets no mark, and follows routes.
func TestLANConnectionsFollowRoutes(t *testing.T) {
	l := newReturnLab(t)
	for _, f := range fams {
		c1 := pcapCount(t, l.isp, "n1", "src host "+l.wanAddr(f, 1))
		c2 := pcapCount(t, l.isp, "n2", "src host "+l.wanAddr(f, 2))
		if got := probe(t, l.lan.ns, "tcp", joinPort(l.far[f.v], 8080)); got != "far" {
			t.Errorf("%s: outbound from the LAN: %q", f.name, got)
		}
		if n := c1(); n == 0 {
			t.Errorf("%s: nothing left by WAN1, the default route", f.name)
		}
		if n := c2(); n != 0 {
			t.Errorf("%s: %d packets left by WAN2", f.name, n)
		}
		for _, r := range l.b.Rows("/rest/firewall/connection?src-address=" + l.lan.addr(f)) {
			if r["return-interface"] != "" {
				t.Errorf("%s: a connection from the LAN has a return mark: %v", f.name, r["return-interface"])
			}
		}
		for _, line := range ctEntries(l.b.NS, f, l.lan.addr(f)) {
			m := strings.Index(line, "mark=")
			if m >= 0 {
				v, _ := strconv.ParseUint(strings.Fields(line[m+5:])[0], 10, 64)
				if v&0x1f000000 != 0 {
					t.Errorf("%s: conntrack shows return bits on a LAN connection: %s", f.name, line)
				}
			}
		}
	}
}

// T-RETURN-4: a LAN numbered from one WAN's routed block leaves by that WAN, and still reaches local
// networks directly, and with no source rule it fails. A prefix that changes updates the rules.
func TestRoutedPrefixWithTheFirewall(t *testing.T) {
	l := newReturnLab(t)
	src := map[int]string{4: "203.0.113.130", 6: "2001:db8:a2:1::2"}
	gw := map[int]string{4: "203.0.113.129", 6: "2001:db8:a2:1::1"}
	pfx := map[int]string{4: "203.0.113.128/26", 6: "2001:db8:a2:1::/64"}
	l.isp.IP("route", "add", pfx[4], "via", l.wanAddr(ipv4, 2), "dev", "n2")
	x := l.b.Begin()
	for _, f := range fams {
		x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, gw[f.v]+"/"+strings.Split(pfx[f.v], "/")[1], "lan0"))
		l.lan.ns.IP(f.flag, "addr", "add", src[f.v]+"/"+strings.Split(pfx[f.v], "/")[1], "dev", "e0", "nodad")
	}
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"443"}})
	x.apply()
	for _, f := range fams {
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.far[f.v], 8080), src[f.v], 0); got != "" {
			t.Errorf("%s: with no source rule it reached the far end by WAN1, whose ISP should drop it: %q", f.name, got)
		}
	}
	x = l.b.Begin()
	x.Set("/ip/settings/interface", "wan2", obj{"routed-prefix": []string{pfx[4]}})
	x.Set("/ipv6/settings/interface", "wan2", obj{"routed-prefix": []string{pfx[6]}})
	x.apply()
	for _, f := range fams {
		c1 := pcapCount(t, l.isp, "n1", "src host "+src[f.v])
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.far[f.v], 8080), src[f.v], 0); got != "far" {
			t.Errorf("%s: with a source rule: %q", f.name, got)
		}
		if n := c1(); n != 0 {
			t.Errorf("%s: %d packets from that prefix on WAN1", f.name, n)
		}
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.srv.addr(f), 443), src[f.v], 0); got != "srv" {
			t.Errorf("%s: the same host, to a local network: %q", f.name, got)
		}
	}
	// A new prefix replaces the rules, with no leftover.
	x = l.b.Begin()
	x.Set("/ip/settings/interface", "wan2", obj{"routed-prefix": []string{"203.0.113.192/26"}})
	x.Set("/ipv6/settings/interface", "wan2", obj{"routed-prefix": []string{"2001:db8:a2:2::/64"}})
	x.apply()
	for _, f := range fams {
		rules := fmt.Sprint(l.b.NS.rules(f))
		old := strings.Split(pfx[f.v], "/")[0]
		if strings.Contains(rules, old) {
			t.Errorf("%s: the old prefix's rule stayed: %s", f.name, rules)
		}
	}
}

// A health check's probes get out, whatever the operator's output policy says, as a check that can't
// probe would withdraw its route. The replies come back by the pin.
func TestCheckProbesGetThroughTheFirewall(t *testing.T) {
	l := newReturnLab(t)
	for _, f := range fams {
		f := f
		x := l.b.Begin()
		x.Add("/firewall/policy", obj{"from": "self", "to": "INTERNET", "default-action": "drop"})
		ck := x.Add("/routing/check", obj{"name": "far-" + f.name, "type": "icmp", "target": l.far[f.v], "interval": "1s", "fail-threshold": 2, "recover-threshold": 1, "timeout": "500ms"})
		x.apply()
		eventually(t, 15*time.Second, "the check comes up, with self to INTERNET dropping everything else, "+f.name, func() bool {
			return fmt.Sprint(l.b.Status("/routing/check", ck)["state"]) == "up"
		})
		// And the policy really does stop everything else, or this proves nothing.
		wantNoAnswer(t, l.b.NS, "tcp", joinPort(l.far[f.v], 8080), "the box's other traffic, "+f.name)
		x = l.b.Begin()
		x.Del("/routing/check", ck)
		for _, p := range l.b.Rows("/rest/firewall/policy") {
			x.Del("/firewall/policy", fmt.Sprint(p["id"]))
		}
		x.apply()
	}
}
