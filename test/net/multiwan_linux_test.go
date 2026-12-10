//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The owner's multi-WAN scenario, T-MWAN-1 to T-MWAN-7:
// WAN1 the main way out, an L2TP session pinned over WAN2 (an LTE-like link) as the first backup,
// WAN2 itself as the last; BGP over WAN1 and over the L2TP, the L2TP's announcements prepended so
// it's the backup, with BFD; a WireGuard provider tunnel for chosen destinations and users, pinned
// to one WAN by its fwmark and a rule; and what the L2TP's underlay route does to LAN clients.
//
//	            lan0 -- lan (10.1.0.2 and .3)
//	          /
//	        box --wan1-- isp1 --\                /-- lns (the L2TP server, BGP AS 64501)
//	          \                  core (far hosts) -- vpn (the WireGuard provider)
//	           --wan2-- isp2 --/
//
// Each ISP drops sources that aren't its customer's, as a real one would, so a packet on the
// wrong WAN, or with the wrong WAN's address, fails rather than passing by luck. The far host
// answers with the address it saw, so one answer says both which way a connection went and what
// NAT made of it.

const (
	mwWAN1v4, mwISP1v4 = "198.51.100.17", "198.51.100.18"
	mwWAN1v6, mwISP1v6 = "2001:db8:a1::1", "2001:db8:a1::2"
	mwWAN2v4, mwISP2v4 = "198.51.100.33", "198.51.100.34"
	mwWAN2v6, mwISP2v6 = "2001:db8:a2::1", "2001:db8:a2::2"
	mwLNS              = "198.51.100.100"                 // the L2TP server, on the lns namespace's loopback
	mwPPPGw, mwPPPBox  = "198.51.100.65", "198.51.100.66" // the session's two ends
	mwPPP6             = "2001:db8:66:"                   // the sessions' IPv6 prefixes, from 2001:db8:66::/48
	mwVPN4, mwVPN6     = "198.51.100.62", "2001:db8:c4::2"
)

func mwFar(f family) string  { return f.pick("198.51.100.250", "2001:db8:fa::250") }
func mwFar2(f family) string { return f.pick("198.51.100.249", "2001:db8:fa::249") }
func mwDef(f family) string  { return f.pick("0.0.0.0/0", "::/0") }

type mwOpts struct {
	l2tp, bgp, wg bool
	// block routes the box's block, 192.0.2.0/24 and 2001:db8:192::/64, to it by WAN1 with static
	// routes, as BGP does with bgp, and lets WAN1's ISP take it as a source.
	block bool
	// prefix1 makes the LAN's IPv6 prefix, 2001:db8:1001::/64, WAN1's provider's, routed to the box by
	// WAN1 and taken from it as a source, and 2001:db8:a2:1::/64 WAN2's, routed to the box by WAN2 for
	// NPTv6: the owner's supported setup for translation on the backup only (A-1751).
	prefix1 bool
	peer    *peerLab // the L2TP server is the peer, through its NIC, instead of the lns namespace
}

type mwLab struct {
	t                     *testing.T
	o                     mwOpts
	b                     *Box
	isp1, isp2, core, lns *NS
	vpn                   *NS
	lan, pi               *fwHost
	k                     *concentrator
	x                     *Tx
	frrs                  map[string]*frr
	vpnPub                string
	nat                   map[string]string // the masquerade rows, by family
}

func newMWLab(t *testing.T, o mwOpts) *mwLab {
	t.Helper()
	if o.bgp {
		requireBIRD(t)
		if frrBin("bfdd") == "" {
			prereq(t, "GAP: no FRR bfdd")
		}
	}
	l := &mwLab{t: t, o: o, b: newFWBox(t, "fw"), frrs: map[string]*frr{}, nat: map[string]string{}}
	l.isp1, l.isp2, l.core = newNS(t, "isp1"), newNS(t, "isp2"), newNS(t, "core")
	veth(t, l.b.NS, "wan1", l.isp1, "up1")
	veth(t, l.b.NS, "wan2", l.isp2, "up2")
	veth(t, l.isp1, "c1", l.core, "i1")
	veth(t, l.isp2, "c2", l.core, "i2")
	l.lan = addHost(t, l.b, "lan0", 1)
	l.lan.ns.IP("addr", "add", "10.1.0.3/24", "dev", "e0")
	l.lan.ns.IP("-6", "addr", "add", "2001:db8:1001::3/64", "dev", "e0", "nodad")
	mids := []*NS{l.isp1, l.isp2, l.core}
	addr := func(n *NS, dev, a4, a6 string) {
		// An administrative down flushes IPv6 addresses unless this is on, and the cuts below are
		// links going down.
		n.Run("sysctl", "-qw", "net.ipv6.conf."+dev+".keep_addr_on_down=1")
		n.IP("addr", "add", a4, "dev", dev)
		n.IP("-6", "addr", "add", a6, "dev", dev, "nodad")
	}
	addr(l.isp1, "up1", mwISP1v4+"/28", mwISP1v6+"/64")
	addr(l.isp2, "up2", mwISP2v4+"/28", mwISP2v6+"/64")
	addr(l.isp1, "c1", "198.51.100.49/30", "2001:db8:c1::1/64")
	addr(l.core, "i1", "198.51.100.50/30", "2001:db8:c1::2/64")
	addr(l.isp2, "c2", "198.51.100.53/30", "2001:db8:c2::1/64")
	addr(l.core, "i2", "198.51.100.54/30", "2001:db8:c2::2/64")
	l.isp1.IP("route", "add", "default", "via", "198.51.100.50")
	l.isp1.IP("-6", "route", "add", "default", "via", "2001:db8:c1::2")
	l.isp2.IP("route", "add", "default", "via", "198.51.100.54")
	l.isp2.IP("-6", "route", "add", "default", "via", "2001:db8:c2::2")
	for _, f := range both {
		l.core.IP(f.flag, "addr", "add", mwFar(f)+f.pick("/32", "/128"), "dev", "lo")
		l.core.IP(f.flag, "addr", "add", mwFar2(f)+f.pick("/32", "/128"), "dev", "lo")
	}
	l.core.IP("route", "add", "198.51.100.16/28", "via", "198.51.100.49")
	l.core.IP("-6", "route", "add", "2001:db8:a1::/64", "via", "2001:db8:c1::1")
	l.core.IP("route", "add", "198.51.100.32/28", "via", "198.51.100.53")
	l.core.IP("-6", "route", "add", "2001:db8:a2::/64", "via", "2001:db8:c2::1")
	// Each ISP takes only its customer's sources. With BGP, the box's own announced block too.
	own1v4, own1v6 := []string{"198.51.100.16/28"}, []string{"2001:db8:a1::/64"}
	if o.bgp || o.block {
		own1v4, own1v6 = append(own1v4, "192.0.2.0/24"), append(own1v6, "2001:db8:192::/64")
	}
	own2v6 := []string{"2001:db8:a2::/64"}
	if o.prefix1 {
		own1v6, own2v6 = append(own1v6, "2001:db8:1001::/64"), append(own2v6, "2001:db8:a2:1::/64")
		l.isp1.IP("-6", "route", "add", "2001:db8:1001::/64", "via", mwWAN1v6)
		l.core.IP("-6", "route", "add", "2001:db8:1001::/64", "via", "2001:db8:c1::1")
		l.isp2.IP("-6", "route", "add", "2001:db8:a2:1::/64", "via", mwWAN2v6)
		l.core.IP("-6", "route", "add", "2001:db8:a2:1::/64", "via", "2001:db8:c2::1")
	}
	mwSpoofFilter(t, l.isp1, "up1", own1v4, own1v6)
	mwSpoofFilter(t, l.isp2, "up2", []string{"198.51.100.32/28"}, own2v6)
	if o.block && !o.bgp {
		l.isp1.IP("route", "add", "192.0.2.0/24", "via", mwWAN1v4)
		l.isp1.IP("-6", "route", "add", "2001:db8:192::/64", "via", mwWAN1v6)
		l.core.IP("route", "add", "192.0.2.0/24", "via", "198.51.100.49")
		l.core.IP("-6", "route", "add", "2001:db8:192::/64", "via", "2001:db8:c1::1")
	}
	if o.l2tp && o.peer == nil {
		l.lns = newNS(t, "lns")
		mids = append(mids, l.lns)
		veth(t, l.core, "l1", l.lns, "c0")
		addr(l.core, "l1", "198.51.100.57/30", "2001:db8:c3::1/64")
		addr(l.lns, "c0", "198.51.100.58/30", "2001:db8:c3::2/64")
		l.lns.IP("addr", "add", mwLNS+"/32", "dev", "lo")
		l.lns.IP("route", "add", "default", "via", "198.51.100.57")
		l.lns.IP("-6", "route", "add", "default", "via", "2001:db8:c3::1")
		l.core.IP("route", "add", mwLNS+"/32", "via", "198.51.100.58")
		l.core.IP("route", "add", "198.51.100.64/28", "via", "198.51.100.58")
		l.core.IP("-6", "route", "add", "2001:db8:66::/48", "via", "2001:db8:c3::2")
		l.k = startConcentrator(t, l.lns, concConf{L2TP: true, L2TPHost: "lns-mw", Pool4: mwPPPBox + "-66", Gateway4: mwPPPGw,
			Pool6: "2001:db8:66::/48,64", EchoEvery: 2})
		serve(t, l.lns, "tcp", joinPort(mwLNS, 7200), "whoami")
		// The tunnel's packets on WAN2's ISP for the whole test, shown if it fails.
		wire := exec.Command("ip", "netns", "exec", l.isp2.Name, "tcpdump", "-n", "-l", "-tttt", "-i", "up2", "udp port 1701")
		var wireOut strings.Builder
		wire.Stdout = &wireOut
		if wire.Start() == nil {
			t.Cleanup(func() { wire.Process.Kill(); wire.Wait() })
		}
		// NETRUN-2 (A-3834): the first IPv4 BFD packets over the tunnel, kept from the start (the last
		// 80 lines of the capture are the end of a 90 s test), shown with the far side's own view if a
		// session stays in Init.
		bfdWire := exec.Command("ip", "netns", "exec", l.isp2.Name, "tcpdump", "-n", "-l", "-tttt", "-i", "up2", "udp port 1701")
		head := &headLines{keep: func(s string) bool { return strings.Contains(s, "BFDv1") && strings.Contains(s, "{IP 198.51.100.") }, max: 120}
		bfdWire.Stdout = head
		if bfdWire.Start() == nil {
			t.Cleanup(func() { bfdWire.Process.Kill(); bfdWire.Wait() })
		}
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("the first IPv4 BFD packets in the tunnel:\n%s", head.String())
				t.Logf("the L2TP server's log:\n%s", l.k.Log())
				pppDebug(t, l.b, "l2tp0")
				lines := strings.Split(wireOut.String(), "\n")
				if len(lines) > 80 {
					lines = lines[len(lines)-80:]
				}
				t.Logf("the tunnel on WAN2, last lines:\n%s", strings.Join(lines, "\n"))
			}
		})
	}
	if o.peer != nil {
		// The peer is the L2TP server: its NIC goes into the core, which masquerades towards it, so
		// the peer needs no route back to anything here.
		mwMoveNIC(t, l.core, o.peer.nic, "peer0")
		l.core.IP("addr", "add", o.peer.l2tpLocal, "dev", "peer0")
		if o.peer.target4 != "" {
			l.core.IP("route", "add", o.peer.target4+"/32", "via", o.peer.l2tpServer)
		}
		nftOn(t, l.core, "table ip mw {\n\tchain post {\n\t\ttype nat hook postrouting priority 100;\n\t\toifname \"peer0\" masquerade\n\t}\n}\n")
	}
	if o.wg {
		l.vpn = newNS(t, "vpn")
		mids = append(mids, l.vpn)
		veth(t, l.core, "v1", l.vpn, "c0")
		addr(l.core, "v1", "198.51.100.61/30", "2001:db8:c4::1/64")
		addr(l.vpn, "c0", mwVPN4+"/30", mwVPN6+"/64")
		l.vpn.IP("route", "add", "default", "via", "198.51.100.61")
		l.vpn.IP("-6", "route", "add", "default", "via", "2001:db8:c4::1")
		// The provider sends what comes out of the tunnel on from its own address.
		nftOn(t, l.vpn, "table inet mw {\n\tchain post {\n\t\ttype nat hook postrouting priority 100;\n\t\toifname \"c0\" masquerade\n\t}\n}\n")
		far := newFar(t, l.vpn, 51820, "10.77.0.1/24", "fd77::1/64")
		l.vpnPub = far.pub
	}
	for _, n := range mids {
		n.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	}
	for _, f := range both {
		serve(t, l.core, "tcp", joinPort(mwFar(f), 7000), "whoami")
		serve(t, l.core, "tcp", joinPort(mwFar2(f), 7000), "whoami")
	}
	if o.bgp {
		l.pi = &fwHost{name: "lanp", ns: newNS(t, "pi"), boxDev: "lanp", dev: "e0", addr4: "192.0.2.2", gw4: "192.0.2.1", addr6: "2001:db8:192::2", gw6: "2001:db8:192::1"}
		veth(t, l.b.NS, "lanp", l.pi.ns, "e0")
		l.pi.ns.IP("addr", "add", "192.0.2.2/24", "dev", "e0")
		l.pi.ns.IP("-6", "addr", "add", "2001:db8:192::2/64", "dev", "e0", "nodad")
		l.pi.ns.IP("route", "add", "default", "via", "192.0.2.1")
		l.pi.ns.IP("-6", "route", "add", "default", "via", "2001:db8:192::1")
		for _, f := range both {
			serve(t, l.pi.ns, "tcp", joinPort(l.pi.addr(f), 7300), "whoami")
		}
		l.startFRRs()
	}
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.default.keep_addr_on_down=1")
	l.b.Start()
	x := l.b.Begin()
	zone := []string{"wan1", "wan2"}
	if o.l2tp {
		zone = append(zone, "l2tp0")
	}
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": zone})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	l.lan.addrRows(x)
	x.Add("/ip/address", obj{"address": mwWAN1v4 + "/28", "interface": "wan1"})
	x.Add("/ipv6/address", obj{"address": mwWAN1v6 + "/64", "interface": "wan1", "no-dad": true})
	x.Add("/ip/address", obj{"address": mwWAN2v4 + "/28", "interface": "wan2"})
	x.Add("/ipv6/address", obj{"address": mwWAN2v6 + "/64", "interface": "wan2", "no-dad": true})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "INTERNET", "name": "out"})
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "self", "dst-service": []string{"ping"}, "name": "ping"})
	for _, f := range both {
		// NAT per WAN: one masquerade for the zone, so each way out shows its own address.
		l.nat[f.name] = x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-zone": []string{"INTERNET"},
			"src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")}, "name": "out-" + f.name})
	}
	if o.wg {
		x.Add("/firewall/zone", obj{"name": "VPN", "interfaces": []string{"wg0"}})
		x.Add("/firewall/rule", obj{"from": "LAN", "to": "VPN", "name": "out-vpn"})
		for _, f := range both {
			x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-zone": []string{"VPN"},
				"src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")}, "name": "vpn-" + f.name})
		}
	}
	if o.bgp {
		x.Add("/firewall/zone", obj{"name": "PI", "interfaces": []string{"lanp"}})
		l.pi.addrRows(x)
		x.Add("/firewall/rule", obj{"from": "PI", "to": "INTERNET", "name": "pi-out"})
		x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "PI", "protocol": []string{"tcp"}, "dst-port": []string{"7300", "6001"}, "name": "pi-in"})
	}
	l.x = x
	return l
}

// mwSpoofFilter makes an ISP drop what its customer sends from addresses that aren't the
// customer's, counting it.
func mwSpoofFilter(t *testing.T, n *NS, dev string, v4, v6 []string) {
	t.Helper()
	nftOn(t, n, fmt.Sprintf(`table inet isp {
	chain in {
		type filter hook prerouting priority -300;
		iifname %q ip saddr != { %s } counter drop
		iifname %q ip6 saddr != { %s, fe80::/10 } counter drop
	}
}
`, dev, strings.Join(v4, ", "), dev, strings.Join(v6, ", ")))
}

var nftPackets = regexp.MustCompile(`packets (\d+)`)

// spoofDrops is how many packets an ISP has dropped for a source that wasn't its customer's.
func spoofDrops(t testing.TB, n *NS) int {
	t.Helper()
	out, err := n.Try("nft", "list", "table", "inet", "isp")
	if err != nil {
		t.Fatalf("nft list table inet isp: %v\n%s", err, out)
	}
	sum := 0
	for _, m := range nftPackets.FindAllStringSubmatch(out, -1) {
		v, _ := strconv.Atoi(m[1])
		sum += v
	}
	return sum
}

// mwCut makes a link silent in one namespace, with its carrier up: what only a check, BFD or a
// keepalive finds. The restore takes it away.
func mwCut(t *testing.T, n *NS, dev string) (restore func()) {
	t.Helper()
	nftOn(t, n, fmt.Sprintf(`table inet cut {
	chain cutin { type filter hook prerouting priority -400; iifname %q drop; }
	chain cutout { type filter hook output priority -400; oifname %q drop; }
	chain cutthrough { type filter hook forward priority -400; oifname %q drop; }
}
`, dev, dev, dev))
	done := false
	restore = func() {
		if !done {
			done = true
			n.Try("nft", "delete", "table", "inet", "cut")
		}
	}
	t.Cleanup(restore)
	return restore
}

// mwMoveNIC moves one of the VM's NICs into a namespace under a new name, and back at the end.
func mwMoveNIC(t *testing.T, n *NS, root, name string) {
	t.Helper()
	run(t, "ip", "link", "set", root, "netns", n.Name)
	n.IP("link", "set", root, "name", name)
	n.IP("link", "set", name, "up")
	t.Cleanup(func() {
		exec.Command("ip", "netns", "exec", n.Name, "ip", "addr", "flush", "dev", name).Run()
		exec.Command("ip", "netns", "exec", n.Name, "ip", "link", "set", name, "down").Run()
		exec.Command("ip", "netns", "exec", n.Name, "ip", "link", "set", name, "name", root).Run()
		exec.Command("ip", "netns", "exec", n.Name, "ip", "link", "set", root, "netns", "1").Run()
	})
}

// watchLink prints what crosses a link for a while, one line a packet, as tcpdump reads it.
func watchLink(t *testing.T, n *NS, dev, filter string, d time.Duration) []string {
	t.Helper()
	out, _ := exec.Command("ip", "netns", "exec", n.Name, "timeout", strconv.Itoa(int(d.Seconds())), "tcpdump", "-n", "-l", "-i", dev, filter).Output()
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// mwTableID is a table's number, from the box's kernel view, to read the table by.
func mwTableID(t *testing.T, b *Box, name string) string {
	t.Helper()
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		if r["name"] == name {
			return strconv.Itoa(num(r["id"]))
		}
	}
	t.Fatalf("no table %s in the kernel view", name)
	return ""
}

// pathOf names the way out from the address the far host saw.
func pathOf(seen string) string {
	switch {
	case seen == "":
		return "none"
	case seen == mwWAN1v4 || seen == mwWAN1v6:
		return "wan1"
	case seen == mwWAN2v4 || seen == mwWAN2v6:
		return "wan2"
	case seen == mwPPPBox || strings.HasPrefix(seen, mwPPP6):
		return "l2tp"
	case seen == mwVPN4 || seen == mwVPN6:
		return "vpn"
	}
	return "other " + seen
}

// via connects from the LAN host, from src if it's set, to a far host, and says which way it went.
func (l *mwLab) via(f family, far, src string) string {
	return pathOf(ask(l.t, l.lan.ns, "tcp", joinPort(far, 7000), src, 0))
}

// waitVia waits until both families' connections from the LAN go the way wanted.
func (l *mwLab) waitVia(t *testing.T, within time.Duration, want, what string) {
	t.Helper()
	for _, f := range both {
		got := ""
		start := time.Now()
		if !poll(within, func() bool { got = l.via(f, mwFar(f), ""); return got == want }) {
			l.dump(t)
			t.Fatalf("%s, %s: the LAN's connections go by %s, wanted %s, after %s", what, f.name, got, want, within)
		}
		t.Logf("%s, %s: by %s after %s", what, f.name, want, time.Since(start).Round(100*time.Millisecond))
	}
}

func (l *mwLab) dump(t *testing.T) {
	t.Helper()
	t.Logf("the box's routes and rules:\n%s", l.b.NS.routeDump())
	if l.o.l2tp {
		code, data := l.b.do("GET", "/rest/interface/l2tp-client/l2tp0/status", "", nil)
		t.Logf("l2tp0 status %d: %s", code, data)
	}
	t.Logf("spoofed drops: isp1 %d, isp2 %d", spoofDrops(t, l.isp1), spoofDrops(t, l.isp2))
}

// l2tpClient is the L2TP client pinned over WAN2, with what a case adds.
func (l *mwLab) l2tpClient(extra obj) obj {
	server := mwLNS
	user, pass := "alice", "secret1"
	if l.o.peer != nil {
		server, user, pass = l.o.peer.l2tpServer, l.o.peer.user, l.o.peer.password
	}
	o := obj{"name": "l2tp0", "connect-to": server, "user": user, "password": pass,
		"underlay-gateway": mwISP2v4, "underlay-interface": "wan2", "hello-interval": 2,
		"lcp-echo-interval": 1, "lcp-echo-failure": 3, "reconnect-delay": "2s",
		"max-mtu": 1400, "max-mru": 1400, "accept-ra-defrtr": false}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func (l *mwLab) l2tpUp() bool {
	st := l.b.Status("/interface/l2tp-client", "l2tp0")
	return st["status"] == "connected" && st["ipcp-state"] == "opened" && st["ipv6cp-state"] == "opened"
}

func (l *mwLab) waitL2TP(t *testing.T, within time.Duration, what string) {
	t.Helper()
	start := time.Now()
	if !poll(within, l.l2tpUp) {
		pppDebug(t, l.b, "l2tp0")
		if l.k != nil {
			t.Logf("the server's log:\n%s", l.k.Log())
		}
		l.dump(t)
		t.Fatalf("%s: l2tp0 not connected within %s", what, within)
	}
	t.Logf("%s: l2tp0 connected after %s", what, time.Since(start).Round(100*time.Millisecond))
}

// tunnelOn counts the L2TP tunnel's packets from the box to its server on each ISP's side of the box,
// over a while. The server's own are left out: it may still be ending a tunnel the box has left.
func (l *mwLab) tunnelOn(t *testing.T, server string, d time.Duration) (wan1, wan2 int) {
	t.Helper()
	c1 := pcapCount(t, l.isp1, "up1", "udp port 1701 and dst host "+server)
	c2 := pcapIfUp(t, l.isp2, "up2", "udp port 1701 and dst host "+server)
	time.Sleep(d)
	return c1(), c2()
}

// pcapIfUp is pcapCount on a link that may be down: tcpdump can't open one, and nothing crosses it.
func pcapIfUp(t *testing.T, n *NS, dev, filter string) (stop func() int) {
	t.Helper()
	if flags := fmt.Sprint(n.LinkJSON(dev)["flags"]); strings.Contains(flags, " UP") || strings.Contains(flags, "[UP") {
		return pcapCount(t, n, dev, filter)
	}
	return func() int { return 0 }
}

// T-MWAN-1. Distances and check-gateway: WAN1, then the L2TP over WAN2, then WAN2, as each goes and
// comes back, on both families, with each way out showing its own NAT address to the far host.
func TestMultiWANFailoverOrder(t *testing.T) {
	l := newMWLab(t, mwOpts{l2tp: true})
	ids := map[string]string{}
	for _, f := range both {
		ids["wan1-"+f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		ids["wan2-"+f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	l.x.Add("/interface/l2tp-client", l.l2tpClient(obj{"add-default-route": true, "default-route-distance": 2, "add-default-route6": true, "default-route6-distance": 2}))
	l.x.Commit()
	l.waitL2TP(t, 60*time.Second, "at the start")
	for _, f := range both {
		f := f
		eventually(t, 40*time.Second, f.name+": all three defaults in the kernel, at 1000, 2001 and 3000", func() bool {
			return hasRoute(l.b.NS, f, "main", "default", 1000) && hasRoute(l.b.NS, f, "main", "default", pppMetric(2)) && hasRoute(l.b.NS, f, "main", "default", 3000)
		})
	}
	l.waitVia(t, 10*time.Second, "wan1", "all up")
	// The tunnel rides WAN2, though WAN1 carries the default.
	if w1, w2 := l.tunnelOn(t, mwLNS, 5*time.Second); w1 != 0 || w2 == 0 {
		t.Errorf("the tunnel's packets: %d by WAN1, %d by WAN2, wanted none and some", w1, w2)
	}

	// WAN1 goes silent, its carrier up: only the check finds it.
	restore1 := mwCut(t, l.isp1, "up1")
	start := time.Now()
	l.waitVia(t, 45*time.Second, "l2tp", "WAN1 silent")
	t.Logf("WAN1 to the L2TP: %s, with check-gateway's 10 s interval and 2 failures", time.Since(start).Round(time.Second))
	for _, f := range both {
		if hasRoute(l.b.NS, f, "main", "default", 1000) {
			t.Errorf("%s: WAN1's default still in the kernel with its gateway silent", f.name)
		}
		if st := l.b.Status(f.route(), ids["wan1-"+f.name]); st["inactive-reason"] != "check-failed" {
			t.Errorf("%s: WAN1's route status: %v", f.name, st)
		}
	}

	// The L2TP server dies too: WAN2 is what's left.
	l.k.Freeze()
	l.waitVia(t, 30*time.Second, "wan2", "WAN1 silent and the L2TP server gone")
	for _, f := range both {
		if hasRoute(l.b.NS, f, "main", "default", pppMetric(2)) {
			t.Errorf("%s: the L2TP's default stayed with its session gone", f.name)
		}
	}

	// The server back: the L2TP again, ahead of WAN2.
	l.k.Stop()
	l.k.start()
	l.waitL2TP(t, 60*time.Second, "the server back")
	l.waitVia(t, 30*time.Second, "l2tp", "the L2TP server back, WAN1 still silent")

	// WAN1 back: it leads again, once one probe answers.
	restore1()
	l.waitVia(t, 40*time.Second, "wan1", "WAN1 back")

	// WAN2's carrier goes, with WAN1 up. WAN1 keeps the default. Where the tunnel goes is the
	// underlay test's question; here it's only recorded.
	l.isp2.IP("link", "set", "up2", "down")
	w1, _ := l.tunnelOn(t, mwLNS, 20*time.Second)
	t.Logf("WAN2's carrier gone for 20 s: %d tunnel packets to the server by WAN1, L2TP up %v", w1, l.l2tpUp())
	for _, f := range both {
		if got := l.via(f, mwFar(f), ""); got != "wan1" {
			t.Errorf("%s: with WAN2's carrier gone, the LAN goes by %s", f.name, got)
		}
	}
	l.isp2.IP("link", "set", "up2", "up")
	l.waitL2TP(t, 60*time.Second, "WAN2 back")
	eventually(t, 30*time.Second, "the tunnel by WAN2 again, and not by WAN1", func() bool {
		w1, w2 := l.tunnelOn(t, mwLNS, 3*time.Second)
		return w1 == 0 && w2 > 0
	})
	l.waitVia(t, 10*time.Second, "wan1", "everything back")
}

// T-MWAN-2. The L2TP's underlay and LAN clients (A-751). The control first, underlay-fallback=yes:
// the host route in main takes a LAN client's connection to the server's address by WAN2 too, and
// with WAN2's carrier gone the tunnel redials by WAN1. Then the default, a strict underlay: the route
// in the client's own table, underlay-l2tp0, behind a blackhole for each family, and a rule for the
// box's own packets to the server. The LAN client goes by WAN1, the tunnel by WAN2, and with WAN2's
// carrier gone nothing of the tunnel's leaves by WAN1. IPv4 underlay: the test server takes no IPv6
// one (A-229); the table's IPv6 blackhole is read, and the IPv6 rule is unit-tested.
func TestMultiWANL2TPUnderlay(t *testing.T) {
	l := newMWLab(t, mwOpts{l2tp: true})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}})
	}
	l.x.Add("/interface/l2tp-client", l.l2tpClient(obj{"underlay-fallback": true}))
	l.x.Commit()
	l.waitL2TP(t, 60*time.Second, "underlay-fallback=yes")
	// Hellos every 2 s, each acked by the server, are never sent again: before go-l2tp's patch 11
	// every hello was retransmitted until the tunnel went down, 37 s in.
	first := l.b.Status("/interface/l2tp-client", "l2tp0")
	time.Sleep(9 * time.Second)
	if st := l.b.Status("/interface/l2tp-client", "l2tp0"); num(st["control-retransmits"]) != 0 || st["local-tunnel-id"] != first["local-tunnel-id"] || !l.l2tpUp() {
		t.Errorf("9 s of hellos the server acks: %v retransmits, tunnel %v then %v", st["control-retransmits"], first["local-tunnel-id"], st["local-tunnel-id"])
	}
	if m := first["underlay-mode"]; m != "fallback, table main" {
		t.Errorf("underlay-mode with underlay-fallback=yes: %v", m)
	}
	if r := l.b.NS.route(ipv4, "main", mwLNS, pppMetric(1)); r == nil || r["gateway"] != mwISP2v4 || r["dev"] != "wan2" {
		t.Fatalf("no underlay route to the server in main by WAN2: %v", l.b.NS.routes(ipv4, "main"))
	}
	lanToServer := func() string {
		return pathOf(ask(t, l.lan.ns, "tcp", joinPort(mwLNS, 7200), "", 0))
	}
	if got := lanToServer(); got != "wan2" {
		t.Errorf("underlay-fallback=yes: a LAN client reaches the server's address by %s, and the host route in main should take it by WAN2", got)
	}
	// WAN2's carrier gone: the tunnel moves to WAN1. This is the leak the strict underlay stops, so
	// it has to be seen here, or the strict case's nothing proves nothing.
	l.isp2.IP("link", "set", "up2", "down")
	w1fall, _ := l.tunnelOn(t, mwLNS, 20*time.Second)
	t.Logf("underlay-fallback=yes, WAN2's carrier gone 20 s: %d tunnel packets by WAN1, connected %v", w1fall, l.l2tpUp())
	if w1fall == 0 {
		t.Errorf("the control: with underlay-fallback=yes and WAN2's carrier gone, no tunnel packets by WAN1, so this test can't see a leak")
	}
	l.isp2.IP("link", "set", "up2", "up")
	eventually(t, 60*time.Second, "the tunnel by WAN2 again", func() bool {
		w1, w2 := l.tunnelOn(t, mwLNS, 3*time.Second)
		return w1 == 0 && w2 > 0 && l.l2tpUp()
	})

	// The default: strict.
	before := l.b.Status("/interface/l2tp-client", "l2tp0")["local-tunnel-id"]
	x := l.b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"underlay-fallback": false})
	x.Commit()
	// A restart: the old session's status shows until it goes, so wait for a new tunnel.
	if !poll(60*time.Second, func() bool {
		st := l.b.Status("/interface/l2tp-client", "l2tp0")
		return l.l2tpUp() && st["local-tunnel-id"] != before
	}) {
		l.dump(t)
		t.Fatalf("no new session with a strict underlay")
	}
	if m := l.b.Status("/interface/l2tp-client", "l2tp0")["underlay-mode"]; m != "strict, table underlay-l2tp0" {
		t.Errorf("underlay-mode, strict: %v", m)
	}
	tbl := mwTableID(t, l.b, "underlay-l2tp0")
	if r := l.b.NS.route(ipv4, tbl, mwLNS, pppMetric(1)); r == nil || r["gateway"] != mwISP2v4 || r["dev"] != "wan2" {
		t.Errorf("no underlay route in table underlay-l2tp0 (%s): %v", tbl, l.b.NS.routes(ipv4, tbl))
	}
	if r := l.b.NS.route(ipv4, "main", mwLNS, -1); r != nil {
		t.Errorf("a strict underlay's route in main: %v", r)
	}
	for _, f := range both {
		if out := l.b.NS.IP(f.flag, "route", "show", "table", tbl); !strings.Contains(out, "blackhole default") {
			t.Errorf("%s: no blackhole in table underlay-l2tp0:\n%s", f.name, out)
		}
	}
	rules := l.b.NS.IP("-4", "rule")
	if !regexp.MustCompile(`from all to ` + regexp.QuoteMeta(mwLNS) + ` iif lo lookup (` + tbl + `|underlay-l2tp0)\b`).MatchString(rules) {
		t.Errorf("no rule iif lo to %s lookup underlay-l2tp0:\n%s", mwLNS, rules)
	}
	if got := lanToServer(); got != "wan1" {
		t.Errorf("strict underlay: a LAN client reaches the server's address by %s, wanted WAN1, the default", got)
	}
	if w1, w2 := l.tunnelOn(t, mwLNS, 5*time.Second); w1 != 0 || w2 == 0 {
		t.Errorf("strict underlay: the tunnel's packets: %d by WAN1, %d by WAN2", w1, w2)
	}
	// WAN2's carrier gone: the tunnel goes nowhere else.
	l.isp2.IP("link", "set", "up2", "down")
	if leaked := watchLink(t, l.isp1, "up1", "udp port 1701 and dst host "+mwLNS, 20*time.Second); len(leaked) != 0 {
		t.Errorf("strict underlay, WAN2's carrier gone: %d tunnel packets left by WAN1:\n%s", len(leaked), strings.Join(leaked, "\n"))
		t.Logf("rules:\n%s\ntable %s:\n%s\nmain:\n%s", l.b.NS.IP("-4", "rule"), tbl, l.b.NS.IP("-4", "route", "show", "table", tbl), l.b.NS.IP("-4", "route"))
	}
	if l.l2tpUp() {
		t.Errorf("connected with WAN2's carrier gone 20 s and nothing by WAN1")
	}
	t.Logf("strict underlay, WAN2's carrier gone 20 s: status %v", l.b.Status("/interface/l2tp-client", "l2tp0")["underlay-route-state"])
	l.isp2.IP("link", "set", "up2", "up")
	l.waitL2TP(t, 60*time.Second, "WAN2 back, strict underlay")
	if w1, w2 := l.tunnelOn(t, mwLNS, 5*time.Second); w1 != 0 || w2 == 0 {
		t.Errorf("strict underlay, WAN2 back: the tunnel's packets: %d by WAN1, %d by WAN2", w1, w2)
	}
}

// T-MWAN-3. Inbound connections on the backup WAN, and on the L2TP, are answered the way they came,
// while WAN1 has the default: return-path's auto, as the box has more than one interface with a
// default. The control is return-path=routes on the same interface, where the reply leaves by WAN1
// and WAN1's ISP drops it, counted.
func TestMultiWANReturnPath(t *testing.T) {
	l := newMWLab(t, mwOpts{l2tp: true})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	l.x.Add("/interface/l2tp-client", l.l2tpClient(obj{"add-default-route": true, "default-route-distance": 2, "add-default-route6": true, "default-route6-distance": 2}))
	l.x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"7100"}, "name": "svc"})
	l.x.Commit()
	l.waitL2TP(t, 60*time.Second, "start")
	l.waitVia(t, 40*time.Second, "wan1", "all up")
	// One listener on :: takes both families.
	serve(t, l.b.NS, "tcp", "[::]:7100", "whoami")
	sessionAddr := func(f family) string {
		if f.v == 4 {
			return mwPPPBox
		}
		for _, a := range l.b.NS.Addrs("l2tp0") {
			if strings.HasPrefix(a, mwPPP6) {
				return strings.Split(a, "/")[0]
			}
		}
		return ""
	}
	fromFar := func(f family, to string) string {
		return ask(t, l.core, "tcp", joinPort(to, 7100), mwFar(f), 0)
	}
	for _, tg := range []struct{ name, dev string }{{"WAN2", "wan2"}, {"the L2TP", "l2tp0"}} {
		target := func(f family) string {
			if tg.dev == "l2tp0" {
				return sessionAddr(f)
			}
			return f.pick(mwWAN2v4, mwWAN2v6)
		}
		row := func(mode string) {
			x := l.b.Begin()
			// return-path is a setting of each family's table (schema version 7).
			for _, p := range []string{"/ip/settings/interface", "/ipv6/settings/interface"} {
				if mode == "routes" {
					x.Add(p, obj{"interface": tg.dev, "return-path": "routes"})
				} else {
					x.Set(p, tg.dev, obj{"return-path": mode})
				}
			}
			x.Commit()
		}
		row("routes")
		for _, f := range both {
			to := target(f)
			if to == "" {
				t.Errorf("%s: no global IPv6 address on l2tp0: %v", f.name, l.b.NS.Addrs("l2tp0"))
				continue
			}
			drops := spoofDrops(t, l.isp1)
			if got := fromFar(f, to); got != "" {
				t.Errorf("%s %s with return-path=routes: answered %q, and the reply should have left by WAN1 and been dropped", tg.name, f.name, got)
			} else if spoofDrops(t, l.isp1) == drops {
				t.Errorf("%s %s with return-path=routes: no answer, and WAN1's ISP dropped nothing, so the control didn't fail the way it should", tg.name, f.name)
			}
		}
		row("auto")
		for _, p := range []string{"/ip/settings/interface", "/ipv6/settings/interface"} {
			if st := l.b.Status(p, tg.dev); !strings.HasPrefix(fmt.Sprint(st["effective-return-path"]), "same-interface") {
				t.Errorf("%s %s: effective-return-path %v", tg.name, p, st["effective-return-path"])
			}
		}
		for _, f := range both {
			to := target(f)
			if to == "" {
				continue
			}
			var got string
			dump := watchLinkDuring(t, l.b.NS, "any", "tcp port 7100", func() { got = fromFar(f, to) })
			if got != mwFar(f) {
				t.Errorf("%s %s with return-path=auto: answered %q, wanted the far host's own address\n%s", tg.name, f.name, got, dump)
				t.Logf("rules:\n%s%s", l.b.NS.IP("-4", "rule"), l.b.NS.IP("-6", "rule"))
				t.Logf("tables:\n%s%s", l.b.NS.IP("-4", "route", "show", "table", "all"), l.b.NS.IP("-6", "route", "show", "table", "all"))
			}
		}
	}
	// A commit that restarts the pinned session: its return table goes with the session and comes
	// back with it, and that isn't the commit failing (Commit fails the test on a revert).
	x := l.b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"max-mtu": 1380, "max-mru": 1380})
	x.Commit()
	if !poll(60*time.Second, func() bool { return l.l2tpUp() && l.b.NS.MTU("l2tp0") == 1380 }) {
		t.Fatalf("the session didn't come back at 1380")
	}
	for _, f := range both {
		to := sessionAddr(f)
		if !poll(60*time.Second, func() bool { to = sessionAddr(f); return to != "" && fromFar(f, to) == mwFar(f) }) {
			t.Errorf("%s: after the session's restart, a connection to its address %q isn't answered", f.name, to)
			out, _ := l.b.NS.Try("sh", "-c", "ip -6 addr show dev l2tp0; sysctl net.ipv6.conf.l2tp0.accept_ra net.ipv6.conf.l2tp0.autoconf net.ipv6.conf.l2tp0.forwarding net.ipv6.conf.l2tp0.disable_ipv6")
			t.Logf("l2tp0:\n%s", out)
		}
	}
}

// watchLinkDuring prints what crosses a link while fn runs.
func watchLinkDuring(t *testing.T, n *NS, dev, filter string, fn func()) string {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "-n", "-l", "-e", "-i", dev, filter)
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	fn()
	time.Sleep(300 * time.Millisecond)
	cmd.Process.Signal(syscall.SIGINT)
	cmd.Wait()
	return out.String()
}

// T-MWAN-4. Flows from the LAN, masqueraded on WAN1, when WAN1 fails over to the L2TP. Their
// mappings name WAN1's address, so they can't go on by another way out: a TCP download, whose
// sender is the far host, and a UDP flow the LAN host keeps sending on from one port, as a phone's
// registration does. Nothing may leave by the L2TP with WAN1's address, the UDP flow has to move,
// and new connections take the L2TP at once. The download's fate is logged. On the way back the
// same holds for a flow started on the L2TP.
func TestMultiWANEstablishedFlowAcrossFailover(t *testing.T) {
	l := newMWLab(t, mwOpts{l2tp: true})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	l.x.Add("/interface/l2tp-client", l.l2tpClient(obj{"add-default-route": true, "default-route-distance": 2, "add-default-route6": true, "default-route6-distance": 2}))
	l.x.Commit()
	l.waitL2TP(t, 60*time.Second, "start")
	l.waitVia(t, 40*time.Second, "wan1", "all up")
	for _, f := range both {
		serveStream(t, l.core, joinPort(mwFar(f), 6001))
		connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(mwFar(f), 6001))
		serve(t, l.core, "udp", joinPort(mwFar(f), 7001), "whoami")
	}
	// The UDP flow: one source port, so one connection, asked every 300 ms while it runs.
	udpFrom := func(f family) string { return joinPort(l.lan.addr(f), 40000) }
	udpOnce := func(f family) string {
		return pathOf(ask(t, l.lan.ns, "udp", joinPort(mwFar(f), 7001), udpFrom(f), 0))
	}
	udpFor := func(f family, d time.Duration) map[string]int {
		seen := map[string]int{}
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			seen[udpOnce(f)]++
		}
		return seen
	}
	for _, f := range both {
		if got := udpOnce(f); got != "wan1" {
			t.Fatalf("%s: the UDP flow starts by %s, wanted WAN1", f.name, got)
		}
		rows := ctEntries(l.b.NS, f, "dport=6001")
		if len(rows) == 0 || !strings.Contains(strings.Join(rows, "\n"), f.pick(mwWAN1v4, mwWAN1v6)) {
			t.Fatalf("%s: no TCP connection masqueraded on WAN1 to test with: %v", f.name, rows)
		}
	}
	measure := func(what, old string, oldAddr func(family) string, newWay string) {
		for _, f := range both {
			stale := pcapCount(t, l.core, map[string]string{"wan1": "i1", "l2tp": "l1"}[newWay], "src host "+oldAddr(f)+" and (tcp port 6001 or udp port 7001)")
			down := pcapCount(t, l.lan.ns, "e0", "tcp port 6001 and src host "+mwFar(f))
			ways := udpFor(f, 8*time.Second)
			s, d := stale(), down()
			t.Logf("%s, %s, 8 s on: %d packets of the old flows left by %s with %s's address; %d of the download reached the LAN; the UDP flow answered by %v",
				what, f.name, s, newWay, old, d, ways)
			// The kernel's masquerade drops a packet whose way out changed and forgets its mapping
			// (nf_nat_oif_changed), so the flow's next packet maps afresh: nothing leaves with the
			// old address, and a flow the LAN keeps sending on moves. A download whose sender is
			// the far host has nothing to move it, and stalls: that's NAT's, measured and logged.
			if s != 0 {
				t.Errorf("%s, %s: %d packets left by %s with %s's address", what, f.name, s, newWay, old)
			}
			if ways[newWay] == 0 {
				t.Errorf("%s, %s: the UDP flow started by %s never moved to %s: %v", what, f.name, old, newWay, ways)
			}
			if got := l.via(f, mwFar(f), ""); got != newWay {
				t.Errorf("%s, %s: a new connection goes by %s, wanted %s", what, f.name, got, newWay)
			}
		}
	}
	restore := mwCut(t, l.isp1, "up1")
	l.waitVia(t, 45*time.Second, "l2tp", "WAN1 silent")
	measure("after failover to the L2TP", "WAN1", func(f family) string { return f.pick(mwWAN1v4, mwWAN1v6) }, "l2tp")
	// A UDP flow from another port starts on the L2TP, for the way back.
	udpFrom = func(f family) string { return joinPort(l.lan.addr(f), 40001) }
	for _, f := range both {
		if got := udpOnce(f); got != "l2tp" {
			t.Errorf("%s: a new UDP flow during the failover goes by %s", f.name, got)
		}
	}
	restore()
	l.waitVia(t, 40*time.Second, "wan1", "WAN1 back")
	measure("after failing back to WAN1", "the L2TP", func(f family) string {
		if f.v == 4 {
			return mwPPPBox
		}
		for _, a := range l.b.NS.Addrs("l2tp0") {
			if strings.HasPrefix(a, mwPPP6) {
				return strings.Split(a, "/")[0]
			}
		}
		return "2001:db8:66::"
	}, "wan1")
}

// T-MWAN-8. flush-on-withdraw (A-753). WAN1's check withdraws its default: with the setting, the
// connections masqueraded to WAN1's own address are ended at once, and one source-NATed to an
// address of the block routed to the box by WAN1, which is on WAN1 too and is the interface's
// routed-prefix, stays, as it can fail over with its address. The control: the same withdrawal
// without the setting ends nothing. Both families, read from the kernel's conntrack table.
func TestMultiWANFlushOnWithdraw(t *testing.T) {
	l := newMWLab(t, mwOpts{block: true})
	block := func(f family) string { return f.pick("192.0.2.10", "2001:db8:192::10") }
	lan2 := func(f family) string { return f.pick("10.1.0.3", "2001:db8:1001::3") }
	wan1 := func(f family) string { return f.pick(mwWAN1v4, mwWAN1v6) }
	ids := map[string]string{}
	for _, f := range both {
		// Off for the control, as it's on by default (A-1302).
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp", "flush-on-withdraw": false})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
		// The block's address on WAN1 itself, so the flush has to leave it out as a kept prefix's.
		a := obj{"address": block(f) + f.pick("/32", "/128"), "interface": "wan1"}
		if f.v == 6 {
			a["no-dad"] = true
		}
		l.x.Add(f.pick("/ip/address", "/ipv6/address"), a)
		// The LAN host's second address leaves with the block's address, ahead of the masquerade.
		l.x.AddBefore("/firewall/nat", l.nat[f.name], obj{"family": f.name, "action": "source-nat", "out-zone": []string{"INTERNET"},
			"src-address": []string{lan2(f)}, "to-addresses": block(f), "name": "block-" + f.name})
	}
	// One row per family: the routed block of each is a setting of its own family's table.
	l.x.Add("/ip/settings/interface", obj{"interface": "wan1", "routed-prefix": []string{"192.0.2.0/24"}})
	l.x.Add("/ipv6/settings/interface", obj{"interface": "wan1", "routed-prefix": []string{"2001:db8:192::/64"}})
	l.x.Commit()
	// From the LAN host's first address: an IPv6 connection with no source takes its second, NATed to the block.
	waitWAN1 := func(what string) {
		for _, f := range both {
			f := f
			got := ""
			if !poll(40*time.Second, func() bool { got = l.via(f, mwFar(f), l.lan.addr(f)); return got == "wan1" }) {
				l.dump(t)
				t.Fatalf("%s, %s: the LAN's connections go by %s, wanted WAN1", what, f.name, got)
			}
		}
	}
	waitWAN1("all up")
	// A connection's conntrack entry, by its source, its port and what NAT made of its source.
	has := func(f family, port, src, nat string) bool {
		for _, e := range ctEntries(l.b.NS, f, "dport="+port+" ") {
			if strings.Contains(e, "src="+src+" ") && strings.Contains(e, " dst="+nat+" ") {
				return true
			}
		}
		return false
	}
	start := func(p int) {
		port := strconv.Itoa(p)
		for _, f := range both {
			serveStream(t, l.core, joinPort(mwFar(f), p))
			connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(mwFar(f), p))
			connectAndWait(t, l.lan.ns, lan2(f), joinPort(mwFar(f), p))
		}
		for _, f := range both {
			f := f
			eventually(t, 10*time.Second, f.name+" port "+port+": a connection masqueraded to WAN1's address and one NATed to the block's", func() bool {
				return has(f, port, l.lan.addr(f), wan1(f)) && has(f, port, lan2(f), block(f))
			})
		}
	}
	cut := func(what string) (restore func()) {
		restore = mwCut(t, l.isp1, "up1")
		for _, f := range both {
			f := f
			eventually(t, 45*time.Second, what+", "+f.name+": WAN1's default withdrawn by its check", func() bool {
				return l.b.Status(f.route(), ids[f.name])["inactive-reason"] == "check-failed"
			})
		}
		time.Sleep(2 * time.Second)
		return restore
	}

	// The control: no flush-on-withdraw.
	start(6001)
	restore := cut("the control")
	for _, f := range both {
		if !has(f, "6001", l.lan.addr(f), wan1(f)) {
			t.Errorf("the control, %s: the connection masqueraded to WAN1's address went with no flush-on-withdraw, so the flush can't be told from something else", f.name)
		}
		if !has(f, "6001", lan2(f), block(f)) {
			t.Errorf("the control, %s: the connection NATed to the block's address went", f.name)
		}
		if st := l.b.Status(f.route(), ids[f.name]); num(st["flushed-connections"]) != 0 || st["last-flush"] != "" {
			t.Errorf("the control, %s: route status %v %v", f.name, st["flushed-connections"], st["last-flush"])
		}
	}
	restore()
	waitWAN1("WAN1 back")

	// flush-on-withdraw on both defaults.
	x := l.b.Begin()
	for _, f := range both {
		x.Set(f.route(), ids[f.name], obj{"flush-on-withdraw": true})
	}
	x.Commit()
	start(6002)
	restore = cut("flush-on-withdraw")
	for _, f := range both {
		f := f
		eventually(t, 10*time.Second, f.name+": the connection masqueraded to WAN1's address ended", func() bool {
			return !has(f, "6002", l.lan.addr(f), wan1(f))
		})
		if !has(f, "6002", lan2(f), block(f)) {
			t.Errorf("%s: the connection NATed to the block's address %s was flushed: %v", f.name, block(f), ctEntries(l.b.NS, f, "dport=6002 "))
		}
		if !has(f, "6001", lan2(f), block(f)) {
			t.Errorf("%s: the control's connection NATed to the block's address was flushed", f.name)
		}
		st := l.b.Status(f.route(), ids[f.name])
		last := fmt.Sprint(st["last-flush"])
		t.Logf("%s: flushed-connections %v, last-flush %s", f.name, st["flushed-connections"], last)
		if num(st["flushed-connections"]) < 1 || !strings.Contains(last, " for "+wan1(f)) || strings.Contains(last, block(f)) {
			t.Errorf("%s: route status flushed-connections %v, last-flush %q: wanted at least one, for %s and not %s", f.name, st["flushed-connections"], last, wan1(f), block(f))
		}
	}
	restore()
	waitWAN1("WAN1 back, after the flush")
}

// T-MWAN-9 (A-1302). Each WAN source-NATed to its own fixed address, not masqueraded. WAN1's
// check withdraws its default: with flush-on-withdraw left at its default, the LAN's UDP flow is
// ended and maps afresh by WAN2, and nothing leaves by WAN2 with WAN1's address, counted by ISP2's
// source filter. The control is the same with flush-on-withdraw=no, which shows the leak the
// counters have to be able to see: the flow keeps WAN1's mapping and would leave by WAN2 with WAN1's
// address, which the WAN guard now drops and counts after NAT (A-1751), so ISP2 sees nothing either
// way. Both families.
func TestMultiWANSourceNATFollowsFailover(t *testing.T) {
	l := newMWLab(t, mwOpts{})
	l.x.Add("/ip/settings/interface", obj{"interface": "wan1"})
	ids := map[string]string{}
	for _, f := range both {
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp", "flush-on-withdraw": false})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
		for _, w := range []struct{ dev, to string }{{"wan1", f.pick(mwWAN1v4, mwWAN1v6)}, {"wan2", f.pick(mwWAN2v4, mwWAN2v6)}} {
			l.x.AddBefore("/firewall/nat", l.nat[f.name], obj{"family": f.name, "action": "source-nat", "out-interface": w.dev,
				"src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")}, "to-addresses": w.to, "name": "fixed-" + w.dev + "-" + f.name})
		}
		serve(t, l.core, "udp", joinPort(mwFar(f), 7001), "whoami")
	}
	l.x.Commit()
	l.waitVia(t, 40*time.Second, "wan1", "all up")
	run := func(what string, port int, wantLeak bool) {
		// One flow per family, from one port, asked every 300 ms, as a phone's registration is.
		udpOnce := func(f family) string {
			return pathOf(ask(t, l.lan.ns, "udp", joinPort(mwFar(f), 7001), joinPort(l.lan.addr(f), port), 0))
		}
		for _, f := range both {
			if got := udpOnce(f); got != "wan1" {
				t.Fatalf("%s, %s: the UDP flow starts by %s, wanted WAN1", what, f.name, got)
			}
		}
		restore := mwCut(t, l.isp1, "up1")
		for _, f := range both {
			f := f
			eventually(t, 45*time.Second, what+", "+f.name+": WAN1's default withdrawn by its check", func() bool {
				return l.b.Status(f.route(), ids[f.name])["inactive-reason"] == "check-failed"
			})
		}
		before := spoofDrops(t, l.isp2)
		guardOf := func() int { return num(l.b.Status("/ip/settings/interface", "wan1")["wan-guard-dropped"]) }
		guardBefore := guardOf()
		ways := map[string]map[string]int{}
		for _, f := range both {
			ways[f.name] = map[string]int{}
		}
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			for _, f := range both {
				ways[f.name][udpOnce(f)]++
			}
		}
		leaked, guarded := spoofDrops(t, l.isp2)-before, guardOf()-guardBefore
		t.Logf("%s: %d packets with another's source dropped by ISP2 and %d by the WAN guard in 6 s; the flows answered by %v", what, leaked, guarded, ways)
		// With no flush, the flows keep WAN1's mapping and would leave by WAN2 with WAN1's address: the
		// WAN guard drops them after NAT (A-1751), so ISP2 never sees them, and they never answer.
		if leaked != 0 {
			t.Errorf("%s: %d packets left by WAN2 with another's address", what, leaked)
		}
		if wantLeak {
			if guarded == 0 || ways["ipv4"]["wan2"] != 0 || ways["ipv6"]["wan2"] != 0 {
				t.Errorf("%s: with no flush the flows should keep WAN1's mapping, the guard drop them, and they never answer: %d guarded, %v. The deny below can't be told from nothing", what, guarded, ways)
			}
		} else {
			if guarded != 0 {
				t.Errorf("%s: the guard dropped %d with the flush on", what, guarded)
			}
			for _, f := range both {
				if ways[f.name]["wan2"] == 0 {
					t.Errorf("%s, %s: the flow never moved to WAN2: %v", what, f.name, ways[f.name])
				}
			}
		}
		restore()
		l.waitVia(t, 40*time.Second, "wan1", what+": WAN1 back")
	}
	run("the control, flush-on-withdraw=no", 40000, true)
	x := l.b.Begin()
	for _, f := range both {
		x.Set(f.route(), ids[f.name], obj{"flush-on-withdraw": nil})
	}
	x.Commit()
	run("flush-on-withdraw by default", 40001, false)
}

// T-MWAN-10 (A-1305). WAN1's default with a check of its own path, and the WAN zone's
// rpf loose, then strict. WAN1 goes silent and comes back: its check has to come up again on both
// families, which on IPv6 it couldn't with a zone rpf, as the filter dropped its replies once the
// route it controls was out. While WAN1 is out, the box's own traffic to the check's target goes by
// WAN2, as forwarded traffic does. The control is the same with rpf off, which always recovered.
func TestMultiWANCheckRecoversUnderZoneRPF(t *testing.T) {
	l := newMWLab(t, mwOpts{})
	ids, checks := map[string]string{}, map[string]string{}
	for _, f := range both {
		checks[f.name] = l.x.Add("/routing/check", obj{"name": "up1-" + f.name, "target": mwFar(f), "gateway": f.pick(mwISP1v4, mwISP1v6), "source-interface": "wan1",
			"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check": checks[f.name]})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	l.x.Commit()
	for _, mode := range []string{"no", "loose", "strict"} {
		x := l.b.Begin()
		x.Set("/firewall/zone", "INTERNET", obj{"rpf": mode})
		x.Commit()
		l.waitVia(t, 40*time.Second, "wan1", "rpf "+mode+": all up")
		restore := mwCut(t, l.isp1, "up1")
		for _, f := range both {
			f := f
			eventually(t, 20*time.Second, "rpf "+mode+", "+f.name+": WAN1's default withdrawn", func() bool {
				return l.b.Status(f.route(), ids[f.name])["inactive-reason"] == "check-failed"
			})
			// The box's own connection to the check's target: by WAN2, not into dead WAN1.
			if got := pathOf(ask(t, l.b.NS, "tcp", joinPort(mwFar(f), 7000), "", 0)); got != "wan2" {
				t.Errorf("rpf %s, %s: the box's own traffic to the check's target went by %s while WAN1 was out", mode, f.name, got)
			}
		}
		restore()
		for _, f := range both {
			f := f
			eventually(t, 20*time.Second, "rpf "+mode+", "+f.name+": the check up again, and WAN1's default back", func() bool {
				return l.b.Status("/routing/check", checks[f.name])["state"] == "up" && l.b.Status(f.route(), ids[f.name])["inactive-reason"] == ""
			})
		}
	}
}

// T-MWAN-5. BGP over WAN1 and over the L2TP, with BFD. The L2TP peer's announcements carry three
// more of our AS, so the far side prefers WAN1; WAN1 going silent moves both directions to the
// L2TP within BFD's detection, and a connection to the box's own block, which isn't masqueraded,
// carries on. The control: the same cut with BFD off takes the hold time.
func TestMultiWANBGPBackupOverL2TP(t *testing.T) {
	l := newMWLab(t, mwOpts{l2tp: true, bgp: true})
	x := l.x
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	for _, c := range []struct {
		chain string
		pref  int
	}{{"from-isp1", 200}, {"from-lns", 100}} {
		x.Add("/routing/filter", obj{"chain": c.chain, "match-prefix": []string{"0.0.0.0/0"}, "set-local-pref": c.pref, "action": "accept"})
		x.Add("/routing/filter", obj{"chain": c.chain, "match-prefix": []string{"::/0"}, "set-local-pref": c.pref, "action": "accept"})
	}
	peers := map[string]string{}
	common := obj{"instance": inst, "hold-time": 30, "keepalive-time": 10, "use-bfd": "yes", "error-wait-time": "5,10"}
	for _, p := range []struct {
		name, addr string
		as         int
		chain, dev string
		net        string
		prepend    int
	}{
		{"isp1-4", mwISP1v4, 64500, "from-isp1", "wan1", "192.0.2.0/24", 0},
		{"isp1-6", mwISP1v6, 64500, "from-isp1", "wan1", "2001:db8:192::/64", 0},
		{"lns-4", mwPPPGw, 64501, "from-lns", "l2tp0", "192.0.2.0/24", 3},
		{"lns-6", "peer%l2tp0", 64501, "from-lns", "", "2001:db8:192::/64", 3},
	} {
		row := obj{"name": p.name, "remote-address": p.addr, "remote-as": p.as, "in-filter": p.chain, "network": []string{p.net}}
		if p.dev != "" {
			row["source-interface"] = p.dev
		}
		if p.prepend > 0 {
			row["output-prepend"] = p.prepend
		}
		for k, v := range common {
			row[k] = v
		}
		peers[p.name] = x.Add("/routing/bgp/peer", row)
	}
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 250})
	}
	x.Add("/interface/l2tp-client", l.l2tpClient(obj{"ipv6-interface-id": "::2"}))
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"7100"}, "name": "svc"})
	// A fixed translation of the LAN's second address to WAN1's own, beside the masquerade of the first: what a
	// check's withdrawal would flush, held across a BGP withdrawal below, which must not.
	for _, f := range both {
		x.AddBefore("/firewall/nat", l.nat[f.name], obj{"family": f.name, "action": "source-nat", "out-interface": "wan1",
			"src-address": []string{f.pick("10.1.0.3", "2001:db8:1001::3")}, "to-addresses": f.pick(mwWAN1v4, mwWAN1v6), "name": "fixed-" + f.name})
	}
	x.Commit()
	l.waitL2TP(t, 60*time.Second, "start")
	l.bgpEstablished(t, 90*time.Second, "isp1-4", "isp1-6", "lns-4", "lns-6")
	l.waitBGPDefault(t, 30*time.Second, "wan1", "start")
	// The prepend, read where it's received, once routing has settled.
	for _, f := range both {
		pfx := f.pick("192.0.2.0/24", "2001:db8:192::/64")
		for _, c := range []struct{ who, sel, want, what string }{
			{"lns", "from:64512", "64512 64512 64512 64512", "the L2TP's peer receives it from us with our AS four times"},
			{"isp1", "from:64512", "64512", "WAN1's peer receives it from us with our AS once"},
			{"core", "best", "64500 64512", "the far side's best path is WAN1's ISP's"},
		} {
			got := ""
			if !poll(30*time.Second, func() bool { got = l.frrPath(t, c.who, f, pfx, c.sel); return got == c.want }) {
				t.Errorf("%s, %s: %s: got %q, wanted %q", f.name, pfx, c.what, got, c.want)
				t.Logf("%s's view:\n%s", c.who, l.frrs[c.who].vtysh(fmt.Sprintf("show bgp %s unicast %s", f.pick("ipv4", "ipv6"), pfx)))
			}
		}
	}
	l.checkPI(t, "all up")
	// The defaults come from BGP, and WAN2 has a static one: two interfaces with a default, so a
	// connection arriving on WAN2 is answered by WAN2, not by BGP's default on WAN1.
	serve(t, l.b.NS, "tcp", "[::]:7100", "whoami")
	for _, f := range both {
		if got := ask(t, l.core, "tcp", joinPort(f.pick(mwWAN2v4, mwWAN2v6), 7100), mwFar(f), 0); got != mwFar(f) {
			_, st := l.b.do("GET", "/rest/ip/settings/interface/wan2/status", "", nil)
			t.Errorf("%s: a connection to WAN2's address, with BGP's default on WAN1: answered %q; WAN2's status: %s", f.name, got, st)
		}
	}
	// The L2TP, BGP's backup, hasn't carried a default yet, so nothing says it's a WAN: measured
	// for MW-2 in open-questions.md, not asserted.
	if got := ask(t, l.core, "tcp", joinPort(mwPPPBox, 7100), mwFar(ipv4), 0); got != mwFar(ipv4) {
		t.Logf("GAP: MW-2: a connection to the L2TP's address before its first failover: answered %q", got)
	} else {
		t.Log("a connection to the L2TP's address before its first failover is answered")
	}
	// A connection from the far side to the box's own block, held through what follows.
	for _, f := range both {
		serveStream(t, l.pi.ns, joinPort(l.pi.addr(f), 6001))
		connectAndWait(t, l.core, mwFar(f), joinPort(l.pi.addr(f), 6001))
	}
	time.Sleep(time.Second)
	for _, f := range both {
		c := pcapCount(t, l.b.NS, "wan1", "tcp port 6001 and host "+mwFar(f))
		time.Sleep(2 * time.Second)
		if n := c(); n == 0 {
			t.Fatalf("%s: the held connection isn't on WAN1 to start with", f.name)
		}
	}

	// Connections held from before the cut, one masqueraded and one translated to WAN1's own address, on a
	// port of their own, and where conntrack has them: mapped to WAN1's address, the reply's destination.
	lan2 := func(f family) string { return f.pick("10.1.0.3", "2001:db8:1001::3") }
	mapped := func(f family, src string) bool {
		for _, e := range ctEntries(l.b.NS, f, "dport=6201 ") {
			if strings.Contains(e, "src="+src+" ") && strings.Contains(e, " dst="+f.pick(mwWAN1v4, mwWAN1v6)+" ") {
				return true
			}
		}
		return false
	}
	for _, f := range both {
		serveStream(t, l.core, joinPort(mwFar(f), 6201))
		connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(mwFar(f), 6201))
		connectAndWait(t, l.lan.ns, lan2(f), joinPort(mwFar(f), 6201))
	}
	for _, f := range both {
		f := f
		eventually(t, 10*time.Second, f.name+": the masqueraded and the fixed connection are mapped to WAN1's address, before the cut", func() bool {
			return mapped(f, l.lan.addr(f)) && mapped(f, lan2(f))
		})
	}

	cutTime := func(what string) time.Duration {
		restore := mwCut(t, l.isp1, "up1")
		start := time.Now()
		l.waitBGPDefault(t, 90*time.Second, "l2tp0", what)
		took := time.Since(start)
		t.Logf("%s: the defaults moved to the L2TP after %s", what, took.Round(100*time.Millisecond))
		// BGP withdrew WAN1's default and no check did: flush-on-withdraw is for checks, so neither held
		// connection is ended, in the kernel's table or in a route's status. The same two connections are ended
		// by a check's withdrawal in TestMultiWANFlushOnWithdraw and TestWANLinkDownFlush, so the table is
		// read where it would show it.
		if what == "with BFD" {
			time.Sleep(3 * time.Second)
			for _, f := range both {
				if !mapped(f, l.lan.addr(f)) || !mapped(f, lan2(f)) {
					t.Errorf("%s: a BGP withdrawal ended a held connection: masqueraded kept %v, fixed kept %v: %v", f.name, mapped(f, l.lan.addr(f)), mapped(f, lan2(f)), ctEntries(l.b.NS, f, "dport=6201 "))
				}
				for _, r := range l.b.Rows("/rest" + f.route()) {
					if st := l.b.Status(f.route(), fmt.Sprint(r["id"])); num(st["flushed-connections"]) != 0 {
						t.Errorf("%s: route %v has ended %v connections after a BGP withdrawal (last flush %v)", f.name, r["id"], st["flushed-connections"], st["last-flush"])
					}
				}
			}
		}
		if what == "with BFD" {
			l.checkPI(t, "WAN1 silent")
			for _, f := range both {
				got := ""
				if !poll(20*time.Second, func() bool {
					got = l.frrPath(t, "core", f, f.pick("192.0.2.0/24", "2001:db8:192::/64"), "best")
					return got == "64501 64512 64512 64512 64512"
				}) {
					t.Errorf("%s: with WAN1 silent, the far side's best path is %q, wanted the L2TP's", f.name, got)
				}
			}
			// The held connection carries on through the L2TP, both ways.
			in := pcapCount(t, l.b.NS, "l2tp0", "tcp port 6001 and src host "+mwFar(ipv4))
			out := pcapCount(t, l.b.NS, "l2tp0", "tcp port 6001 and src host "+l.pi.addr4)
			in6 := pcapCount(t, l.b.NS, "l2tp0", "tcp port 6001 and src host "+mwFar(ipv6))
			out6 := pcapCount(t, l.b.NS, "l2tp0", "tcp port 6001 and src host "+l.pi.addr6)
			time.Sleep(3 * time.Second)
			if a, b, c, d := in(), out(), in6(), out6(); a == 0 || b == 0 || c == 0 || d == 0 {
				t.Errorf("the connection held from before the cut, on the L2TP: IPv4 %d in, %d out; IPv6 %d in, %d out", a, b, c, d)
			}
		}
		restore()
		l.bgpEstablished(t, 90*time.Second, "isp1-4", "isp1-6")
		l.waitBGPDefault(t, 60*time.Second, "wan1", what+", restored")
		return took
	}
	// Each session's BFD, as its status says it, against BIRD's own list.
	if !poll(20*time.Second, func() bool {
		for _, r := range l.b.Rows("/rest/routing/bgp/session") {
			if r["bfd-state"] != "Up" {
				return false
			}
		}
		return true
	}) {
		for _, r := range l.b.Rows("/rest/routing/bgp/session") {
			t.Errorf("session %v: bfd-state %v", r["name"], r["bfd-state"])
		}
		t.Logf("BIRD's BFD:\n%s", birdc(l.b, "show bfd sessions"))
		t.Logf("BIRD's BFD in full:\n%s", birdc(l.b, "show bfd sessions all"))
		if fr := l.frrs["lns"]; fr != nil {
			t.Logf("the far side's BFD peers:\n%s", fr.vtysh("show bfd peers"))
		}
		t.Logf("the box's route to the L2TP's peer:\n%s%s", l.b.NS.IP("route", "get", "198.51.100.65"), l.b.NS.IP("-s", "link", "show", "l2tp0"))
	}
	withBFD := cutTime("with BFD")
	if withBFD > 8*time.Second {
		t.Errorf("with BFD, failover took %s", withBFD.Round(100*time.Millisecond))
	}
	// The control: BFD off on WAN1's peers, and the hold time decides.
	x = l.b.Begin()
	x.Set("/routing/bgp/peer", peers["isp1-4"], obj{"use-bfd": "no"})
	x.Set("/routing/bgp/peer", peers["isp1-6"], obj{"use-bfd": "no"})
	x.Commit()
	l.bgpEstablished(t, 90*time.Second, "isp1-4", "isp1-6")
	l.waitBGPDefault(t, 60*time.Second, "wan1", "BFD off")
	without := cutTime("without BFD")
	if without < 15*time.Second {
		t.Errorf("without BFD, failover took %s, under the 30 s hold time: BFD can't be what made the first fast", without.Round(100*time.Millisecond))
	}
}

func (l *mwLab) bgpEstablished(t *testing.T, within time.Duration, names ...string) {
	t.Helper()
	ok := poll(within, func() bool {
		up := map[string]bool{}
		for _, r := range l.b.Rows("/rest/routing/bgp/session") {
			if r["state"] == "Established" {
				up[fmt.Sprint(r["name"])] = true
			}
		}
		for _, n := range names {
			if !up[n] {
				return false
			}
		}
		return true
	})
	if !ok {
		for _, r := range l.b.Rows("/rest/routing/bgp/session") {
			t.Logf("session %v: %v, last error %q", r["name"], r["state"], r["last-error"])
		}
		for n, f := range l.frrs {
			out, err := f.ns.Try("vtysh", "--vty_socket", f.dir, "-c", "show bgp summary")
			t.Logf("%s: %v %s", n, err, out)
			logs, _ := f.ns.Try("sh", "-c", "ls -la "+f.dir+"; tail -n 30 "+f.dir+"/*.log")
			t.Logf("%s's files and logs:\n%s", n, logs)
		}
		t.Logf("BIRD:\n%s", birdc(l.b, "show protocols all"))
		l.dump(t)
		t.Fatalf("sessions %v not established within %s", names, within)
	}
}

// waitBGPDefault waits for the BGP default of both families, metric 20006, by dev.
func (l *mwLab) waitBGPDefault(t *testing.T, within time.Duration, dev, what string) {
	t.Helper()
	for _, f := range both {
		f := f
		if !poll(within, func() bool {
			r := l.b.NS.route(f, "main", "default", 20006)
			return r != nil && fmt.Sprint(r["dev"]) == dev
		}) {
			t.Logf("BIRD's routes:\n%s", birdRoutes(l.b.NS))
			t.Logf("BIRD's defaults:\n%s%s", birdc(l.b, "show route 0.0.0.0/0 all"), birdc(l.b, "show route ::/0 all"))
			t.Logf("BIRD's sessions:\n%s", birdc(l.b, "show protocols all"))
			t.Logf("BIRD's filtered routes:\n%s", birdc(l.b, "show route filtered all"))
			t.Logf("BIRD's neighbors and interfaces:\n%s", birdc(l.b, "show interfaces"))
			t.Logf("after reload in all: %s", birdc(l.b, "reload in all"))
			time.Sleep(3 * time.Second)
			t.Logf("::/0 now:\n%s", birdc(l.b, "show route ::/0 all"))
			if fr := l.frrs["lns"]; fr != nil {
				t.Logf("the L2TP's peer:\n%s\n%s", fr.vtysh("show bgp ipv6 unicast summary"), fr.vtysh("show bgp ipv6 unicast neighbors fe80::2 advertised-routes"))
			}
			l.dump(t)
			t.Fatalf("%s, %s: no BGP default by %s within %s", what, f.name, dev, within)
		}
	}
}

// checkPI connects from the far side to the box's own block, on both families: it isn't masqueraded,
// so the host behind the box sees the far host's own address.
func (l *mwLab) checkPI(t *testing.T, what string) {
	t.Helper()
	for _, f := range both {
		var got string
		if !poll(20*time.Second, func() bool {
			got = ask(t, l.core, "tcp", joinPort(l.pi.addr(f), 7300), mwFar(f), 0)
			return got == mwFar(f)
		}) {
			t.Errorf("%s, %s: the far host to the box's own block: %q", what, f.name, got)
		}
	}
}

// frrPath reads the AS path of a prefix as one FRR has it: its best path with sel "best", or with
// sel "from:<as>" the path it received from that AS, the first on the path.
func (l *mwLab) frrPath(t *testing.T, who string, f family, pfx, sel string) string {
	t.Helper()
	out := l.frrs[who].vtysh(fmt.Sprintf("show bgp %s unicast %s json", f.pick("ipv4", "ipv6"), pfx))
	var doc struct {
		Paths []struct {
			ASPath struct {
				String string `json:"string"`
			} `json:"aspath"`
			Bestpath *struct {
				Overall bool `json:"overall"`
			} `json:"bestpath"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return ""
	}
	from, byAS := strings.CutPrefix(sel, "from:")
	for _, p := range doc.Paths {
		first, _, _ := strings.Cut(p.ASPath.String, " ")
		if byAS && first == from || !byAS && p.Bestpath != nil && p.Bestpath.Overall {
			return p.ASPath.String
		}
	}
	return ""
}

// startFRRs runs the far side's BGP: WAN1's ISP (AS 64500), the L2TP server's (AS 64501), each
// sending the box a default and peering with the core (AS 64510), which announces the far hosts.
// BFD runs on the sessions to the box.
func (l *mwLab) startFRRs() {
	t := l.t
	head := func(name string, as int, id string) string {
		return fmt.Sprintf("hostname %s\nrouter bgp %d\n bgp router-id %s\n no bgp ebgp-requires-policy\n no bgp network import-check\n", name, as, id)
	}
	nb := func(addr string, as int, extra ...string) string {
		s := fmt.Sprintf(" neighbor %s remote-as %d\n", addr, as)
		for _, e := range extra {
			s += fmt.Sprintf(" neighbor %s %s\n", addr, e)
		}
		return s
	}
	isp1 := head("isp1", 64500, mwISP1v4) +
		nb(mwWAN1v4, 64512, "timers 10 30", "bfd") + nb(mwWAN1v6, 64512, "timers 10 30", "bfd") +
		nb("198.51.100.50", 64510, "timers 3 9") + nb("2001:db8:c1::2", 64510, "timers 3 9") +
		" address-family ipv4 unicast\n  neighbor " + mwWAN1v4 + " activate\n  neighbor " + mwWAN1v4 + " default-originate\n  neighbor 198.51.100.50 activate\n  no neighbor " + mwWAN1v6 + " activate\n  no neighbor 2001:db8:c1::2 activate\n exit-address-family\n" +
		" address-family ipv6 unicast\n  neighbor " + mwWAN1v6 + " activate\n  neighbor " + mwWAN1v6 + " default-originate\n  neighbor 2001:db8:c1::2 activate\n exit-address-family\n"
	lns := head("lns", 64501, "198.51.100.58") +
		nb(mwPPPBox, 64512, "timers 10 30", "bfd") + nb("fe80::2", 64512, "interface ppp0", "timers 10 30", "bfd") +
		nb("198.51.100.57", 64510, "timers 3 9") + nb("2001:db8:c3::1", 64510, "timers 3 9") +
		" address-family ipv4 unicast\n  neighbor " + mwPPPBox + " activate\n  neighbor " + mwPPPBox + " default-originate\n  neighbor 198.51.100.57 activate\n  no neighbor fe80::2 activate\n  no neighbor 2001:db8:c3::1 activate\n exit-address-family\n" +
		" address-family ipv6 unicast\n  neighbor fe80::2 activate\n  neighbor fe80::2 default-originate route-map ll-next-hop\n  neighbor fe80::2 route-map ll-next-hop out\n  neighbor 2001:db8:c3::1 activate\n exit-address-family\n" +
		// FRR's own link-local on the session's interface, which appears with the session, is sent
		// as the next hop only if zebra had it when the session came up; otherwise "::" alone,
		// which BIRD rightly takes as a withdraw. Said outright, it's there every time. The default
		// it originates takes its own route-map, not the session's outbound one.
		"route-map ll-next-hop permit 10\n set ipv6 next-hop peer-address\n"
	core := head("core", 64510, "198.51.100.50") +
		nb("198.51.100.49", 64500, "timers 3 9") + nb("2001:db8:c1::1", 64500, "timers 3 9") +
		nb("198.51.100.58", 64501, "timers 3 9") + nb("2001:db8:c3::2", 64501, "timers 3 9") +
		" address-family ipv4 unicast\n  network 198.51.100.240/28\n  neighbor 198.51.100.49 activate\n  neighbor 198.51.100.58 activate\n  no neighbor 2001:db8:c1::1 activate\n  no neighbor 2001:db8:c3::2 activate\n exit-address-family\n" +
		" address-family ipv6 unicast\n  network 2001:db8:fa::/64\n  neighbor 2001:db8:c1::1 activate\n  neighbor 2001:db8:c3::2 activate\n exit-address-family\n"
	l.frrs["isp1"] = startFRR(t, l.isp1, map[string]string{"bgpd": isp1, "bfdd": ""})
	l.frrs["lns"] = startFRR(t, l.lns, map[string]string{"bgpd": lns, "bfdd": ""})
	l.frrs["core"] = startFRR(t, l.core, map[string]string{"bgpd": core})
}

// T-MWAN-6. A WireGuard provider tunnel for chosen destinations and one user, by rules, and pinned
// to WAN2 by its fwmark and a rule. Before the mark the tunnel's UDP follows the default, by WAN1,
// which is the control for the capture after.
func TestMultiWANWireGuardByMark(t *testing.T) {
	l := newMWLab(t, mwOpts{wg: true})
	priv := wgKeys(t)
	pub := wgPub(t, priv)
	x := l.x
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}})
		x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	tun := x.Add("/interface/wireguard", obj{"name": "wg0", "private-key": priv, "listen-port": 51821})
	peer := x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": l.vpnPub, "name": "provider", "endpoint-address": mwVPN4, "endpoint-port": 51820,
		"allowed-address": []string{"0.0.0.0/0", "::/0"}, "persistent-keepalive": 1})
	x.Add("/ip/address", obj{"address": "10.77.0.2/24", "interface": "wg0"})
	x.Add("/ipv6/address", obj{"address": "fd77::2/64", "interface": "wg0", "no-dad": true})
	x.Add("/routing/table", obj{"name": "vpn"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{"wg0"}, "routing-table": "vpn"})
		// A chosen destination by the tunnel, for everyone.
		x.Add("/routing/rule", obj{"dst-address": mwFar(f) + f.pick("/32", "/128"), "table": "vpn"})
		// One user sends everything by the tunnel, or nothing.
		x.Add("/routing/rule", obj{"src-address": f.pick("10.1.0.3/32", "2001:db8:1001::3/128"), "action": "lookup-only-in-table", "table": "vpn"})
	}
	x.Commit()
	l.vpn.Run("wg", "set", "wg0", "peer", pub, "allowed-ips", "10.77.0.2/32,fd77::2/128")
	// Up once the provider has a handshake from the box: the box's firewall answers no ping from
	// the tunnel, which has no rule to self.
	eventually(t, 20*time.Second, "the provider's tunnel up", func() bool {
		out, _ := l.vpn.Try("wg", "show", "wg0", "latest-handshakes")
		f := strings.Fields(out)
		return len(f) == 2 && f[1] != "0"
	})
	steer := func(what string) {
		t.Helper()
		for _, f := range both {
			if got := l.via(f, mwFar(f), l.lan.addr(f)); got != "vpn" {
				t.Errorf("%s, %s: the chosen destination goes by %s, wanted the tunnel", what, f.name, got)
			}
			if got := l.via(f, mwFar2(f), l.lan.addr(f)); got != "wan1" {
				t.Errorf("%s, %s: another destination goes by %s, wanted WAN1, the default", what, f.name, got)
			}
			if got := l.via(f, mwFar2(f), f.pick("10.1.0.3", "2001:db8:1001::3")); got != "vpn" {
				t.Errorf("%s, %s: the tunnel's user goes by %s, wanted the tunnel", what, f.name, got)
			}
		}
	}
	steer("no mark")
	udpOn := func(port string) (int, int) {
		c1 := pcapCount(t, l.isp1, "up1", "udp port "+port)
		c2 := pcapIfUp(t, l.isp2, "up2", "udp port "+port)
		time.Sleep(4 * time.Second)
		return c1(), c2()
	}
	for _, f := range both {
		x := l.b.Begin()
		x.Set("/interface/wireguard/peer", peer, obj{"endpoint-address": f.pick(mwVPN4, mwVPN6)})
		x.Commit()
		time.Sleep(2 * time.Second)
		w1, w2 := udpOn("51820")
		t.Logf("%s endpoint, no mark: the tunnel's UDP in 4 s, %d by WAN1, %d by WAN2", f.name, w1, w2)
		if w1 == 0 || w2 != 0 {
			t.Errorf("%s endpoint, no mark: the tunnel's UDP %d by WAN1, %d by WAN2, wanted some and none", f.name, w1, w2)
		}
	}
	// The mark and the rule: the tunnel's own packets by WAN2, fail closed.
	x = l.b.Begin()
	x.Set("/interface/wireguard", tun, obj{"fwmark": 0x77})
	x.Add("/routing/table", obj{"name": "wan2"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "routing-table": "wan2"})
	}
	x.Add("/routing/rule", obj{"fwmark": 0x77, "action": "lookup-only-in-table", "table": "wan2"})
	x.Commit()
	for _, f := range both {
		x := l.b.Begin()
		x.Set("/interface/wireguard/peer", peer, obj{"endpoint-address": f.pick(mwVPN4, mwVPN6)})
		x.Commit()
		time.Sleep(2 * time.Second)
		w1, w2 := udpOn("51820")
		t.Logf("%s endpoint, marked: the tunnel's UDP in 4 s, %d by WAN1, %d by WAN2", f.name, w1, w2)
		if w1 != 0 || w2 == 0 {
			t.Errorf("%s endpoint, marked: the tunnel's UDP %d by WAN1, %d by WAN2, wanted none and some", f.name, w1, w2)
			t.Logf("rules:\n%s%s", l.b.NS.IP("-4", "rule"), l.b.NS.IP("-6", "rule"))
		}
		steer(f.name + " endpoint, marked")
	}
	// WAN2 gone: the marked tunnel has nowhere to go, and WAN1 doesn't take it.
	l.isp2.IP("link", "set", "up2", "down")
	if w1, _ := udpOn("51820"); w1 != 0 {
		t.Errorf("WAN2's carrier gone: %d of the marked tunnel's packets left by WAN1", w1)
	}
	l.isp2.IP("link", "set", "up2", "up")
	// The tunnel down: its user gets nothing, and everyone else still has WAN1. That's the control.
	l.vpn.IP("link", "set", "wg0", "down")
	for _, f := range both {
		if got := l.via(f, mwFar2(f), f.pick("10.1.0.3", "2001:db8:1001::3")); got != "none" {
			t.Errorf("%s: with the tunnel down, its user's connection went by %s", f.name, got)
		}
		if got := l.via(f, mwFar2(f), l.lan.addr(f)); got != "wan1" {
			t.Errorf("%s: with the tunnel down, others go by %s, wanted WAN1", f.name, got)
		}
	}
}

// T-MWAN-7. The same L2TP pinning against the peer, an independent server, through a real NIC:
// the tunnel by WAN2 while WAN1 has the default, a LAN client's way to the server's address in
// main and in a table of its own, and WAN1's failover to the session. IPv4: the peer takes L2TP
// over IPv4 here, and its far target is IPv4.
func TestMultiWANPeerL2TP(t *testing.T) {
	p := peerLabOf(t)
	if p.l2tpServer == "" || p.l2tpLocal == "" || p.target4 == "" {
		t.Skip("FW_PEER_L2TP_SERVER, FW_PEER_L2TP_LOCAL and FW_PEER_TARGET4 are needed for the multi-WAN case")
	}
	l := newMWLab(t, mwOpts{l2tp: true, peer: p})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
	}
	id := l.x.Add("/interface/l2tp-client", l.l2tpClient(obj{"add-default-route": true, "default-route-distance": 2, "underlay-fallback": true}))
	l.x.Commit()
	t.Cleanup(func() {
		x := l.b.Begin()
		x.Set("/interface/l2tp-client", id, obj{"disabled": true})
		x.CommitRaw()
		time.Sleep(p.settle)
	})
	l.waitL2TP(t, 60*time.Second, "against the peer")
	if w1, w2 := l.tunnelOn(t, p.l2tpServer, 5*time.Second); w1 != 0 || w2 == 0 {
		t.Errorf("the tunnel's packets: %d by WAN1, %d by WAN2", w1, w2)
	}
	routeOf := func(dst string) string {
		out := l.b.NS.routeGet(ipv4, dst, "from", l.lan.addr4, "iif", "lan0")
		for _, d := range []string{"wan1", "wan2", "l2tp0"} {
			if strings.Contains(out, "dev "+d+" ") || strings.HasSuffix(out, "dev "+d) {
				return d
			}
		}
		return out
	}
	if got := routeOf(p.l2tpServer); got != "wan2" {
		t.Errorf("underlay-fallback=yes: the kernel sends a LAN client to the peer's address by %s, and the host route in main should say WAN2", got)
	}
	if !l.lan.ns.Ping(p.l2tpServer) {
		t.Errorf("underlay in main: the LAN host can't reach the peer's address at all")
	}
	x := l.b.Begin()
	before := l.b.Status("/interface/l2tp-client", "l2tp0")["local-tunnel-id"]
	x.Set("/interface/l2tp-client", id, obj{"underlay-fallback": false})
	x.Commit()
	// A restart: the old session's status shows until it goes, so wait for a new tunnel.
	if !poll(60*time.Second, func() bool {
		return l.l2tpUp() && l.b.Status("/interface/l2tp-client", "l2tp0")["local-tunnel-id"] != before
	}) {
		l.dump(t)
		t.Fatalf("no new session with a strict underlay")
	}
	if got := routeOf(p.l2tpServer); got != "wan1" {
		t.Errorf("strict underlay: a LAN client goes to the peer's address by %s, wanted WAN1", got)
	}
	if !l.lan.ns.Ping(p.l2tpServer) {
		t.Errorf("strict underlay: the LAN host can't reach the peer's address by WAN1")
	}
	if w1, w2 := l.tunnelOn(t, p.l2tpServer, 5*time.Second); w1 != 0 || w2 == 0 {
		t.Errorf("strict underlay: the tunnel's packets: %d by WAN1, %d by WAN2", w1, w2)
	}
	// WAN1 silent: the LAN's way to the target behind the peer moves to the session.
	if got := routeOf(p.target4); got != "wan1" || !l.lan.ns.Ping(p.target4) {
		t.Errorf("all up: the target behind the peer by %s", got)
	}
	restore := mwCut(t, l.isp1, "up1")
	if !poll(45*time.Second, func() bool { return routeOf(p.target4) == "l2tp0" && l.lan.ns.Ping(p.target4) }) {
		l.dump(t)
		t.Errorf("WAN1 silent: the target behind the peer by %s", routeOf(p.target4))
	}
	restore()
	if !poll(40*time.Second, func() bool { return routeOf(p.target4) == "wan1" }) {
		t.Errorf("WAN1 back: the target by %s", routeOf(p.target4))
	}
}

// And the check settings. Not read back on the lab yet: what each does is a route's check, which
// TestCheckControlsItsRoute reads from the kernel; the rows' plumbing is unit tested.
func init() {
	coveredBy(map[string]string{
		"/ip/route if-all-checks-down":                 "unit TestKeepWhenEveryCheckIsDown, both families; not yet a lab test (A-1310)",
		"/ipv6/route if-all-checks-down":               "unit TestKeepWhenEveryCheckIsDown, both families; not yet a lab test (A-1310)",
		"/interface/pppoe-client default-route-check":  "unit TestPPPDefaultsCarryTheirCheck: the default row's check, which withdraws it as TestCheckControlsItsRoute reads; not yet a lab test (A-1306)",
		"/interface/pppoe-client default-route6-check": "unit TestPPPDefaultsCarryTheirCheck, as default-route-check",
		"/interface/l2tp-client default-route-check":   "the same code as PPPoE's, in TestPPPDefaultsCarryTheirCheck",
		"/interface/l2tp-client default-route6-check":  "the same code as PPPoE's, in TestPPPDefaultsCarryTheirCheck",
	})
}

// headLines keeps the first max lines a writer is given that keep accepts: the start of a capture, which
// a tail of its last lines loses.
type headLines struct {
	keep func(string) bool
	max  int
	mu   sync.Mutex
	part string
	out  []string
}

func (h *headLines) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.part += string(p)
	for {
		i := strings.IndexByte(h.part, '\n')
		if i < 0 {
			break
		}
		line := h.part[:i]
		h.part = h.part[i+1:]
		if len(h.out) < h.max && h.keep(line) {
			h.out = append(h.out, line)
		}
	}
	return len(p), nil
}

func (h *headLines) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.out, "\n")
}
