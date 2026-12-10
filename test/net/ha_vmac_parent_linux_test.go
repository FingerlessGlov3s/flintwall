//go:build linux

package nettest

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-HA-10 (A-3173 to A-3176): with use-vmac the hosts' traffic to the gateway arrives on the macvlan,
// and everything written for the parent by name must still see it. A pair as TestHAVMAC's, with, on
// the LAN parent lan0 and the WAN parent wan0:
//
//   - a firewall rule dropping, by in-interface=lan0, what the host sends to one of the server's
//     addresses (.11); the server's .10 is reached (the positive control);
//   - a /routing/rule on lan0 with action prohibit for another of its addresses (.12): the host is
//     told the destination is prohibited, which only that rule says;
//   - rpf=strict on the LAN with host-length virtual addresses, so no route back is on the macvlan:
//     the host's pings still pass, and a source routed by the WAN, sent from the host, is dropped
//     and counted;
//   - a change-mss row with clamp-interface=lan0 and new-mss 1200: the server reads 1200 in the
//     host's SYN;
//   - return-path=same-interface on wan0: the server's ping to the WAN's virtual address makes a
//     connection whose mark holds the return slot, read from conntrack;
//   - flow offload: the flowtable holds the macvlans.
//
// The control is the same pair without use-vmac, where every one of these works on the parent: so a
// check that passes there and fails with the virtual MAC is the finding, and each deny is shown to be
// the row's own work. Both families throughout, and on both boxes as the active.
func TestHAVMACParentRows(t *testing.T) {
	for _, mode := range []struct {
		name string
		vmac bool
	}{{"control-real-mac", false}, {"vmac", true}} {
		t.Run(mode.name, func(t *testing.T) {
			p := newHAPair(t, obj{"conntrack-sync": false})
			for _, a := range []string{"198.51.100.11/24", "198.51.100.12/24"} {
				p.server.IP("addr", "add", a, "dev", "e0")
			}
			for _, a := range []string{"2001:db8:2::11/64", "2001:db8:2::12/64"} {
				p.server.IP("-6", "addr", "add", a, "dev", "e0", "nodad")
			}
			x := p.a.Begin()
			// Host-length virtual addresses on the LAN: the route back to the host is the parent's alone.
			x.Set("/system/ha/vrrp", "lan4", obj{"virtual-address": []string{"192.0.2.1/32"}, "use-vmac": mode.vmac})
			x.Set("/system/ha/vrrp", "lan6", obj{"virtual-address": []string{"fe80::1/64", "2001:db8:1::1/128"}, "use-vmac": mode.vmac})
			x.Set("/system/ha/vrrp", "wan4", obj{"use-vmac": mode.vmac})
			x.Set("/system/ha/vrrp", "wan6", obj{"use-vmac": mode.vmac})
			x.Add("/firewall/rule", obj{"name": "drop-by-parent", "from": "LAN", "to": "WAN", "in-interface": "lan0",
				"dst-address": []string{"198.51.100.11", "2001:db8:2::11"}, "action": "drop"})
			x.Add("/firewall/rule", obj{"name": "wan-ping4", "from": "WAN", "to": "self", "protocol": []string{"icmp"}, "action": "accept"})
			x.Add("/firewall/rule", obj{"name": "wan-ping6", "from": "WAN", "to": "self", "protocol": []string{"ipv6-icmp"}, "action": "accept"})
			x.Add("/routing/rule", obj{"family": "ipv4", "interface": "lan0", "dst-address": "198.51.100.12/32", "action": "prohibit"})
			x.Add("/routing/rule", obj{"family": "ipv6", "interface": "lan0", "dst-address": "2001:db8:2::12/128", "action": "prohibit"})
			x.Add("/firewall/mangle", obj{"name": "lan-clamp", "chain": "forward", "action": "change-mss", "clamp-interface": "lan0", "new-mss": 1200})
			x.Add("/ip/settings/interface", obj{"interface": "wan0", "return-path": "same-interface"})
			x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
			// A pair with offload on makes the flowtable; WAN to LAN drops, as with no policy.
			x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop", "offload": true})
			applied(t, x.commitAcked())
			// Both boxes have the rows: the routing rules are the last thing replicated to be applied.
			for _, b := range []*Box{p.a, p.b} {
				eventually(t, 60*time.Second, b.NS.Name+" has the routing rules and the drop row", func() bool {
					r4, _ := b.NS.Try("ip", "-4", "rule")
					r6, _ := b.NS.Try("ip", "-6", "rule")
					rs, _ := b.NS.Try("nft", "list", "ruleset")
					return strings.Contains(r4, "198.51.100.12 iif lan0") && strings.Contains(r6, "2001:db8:2::12 iif lan0") && strings.Contains(rs, "198.51.100.11")
				})
				if mode.vmac {
					eventually(t, 60*time.Second, b.NS.Name+" has the macvlans", func() bool {
						for _, i := range vmacInsts {
							if !b.NS.Has(i.macvlan()) {
								return false
							}
						}
						return true
					})
				}
			}
			p.waitRoles(t, "active", "standby")
			time.Sleep(8 * time.Second) // keepalived's second batch of gratuitous ARPs, as TestHAVMAC
			check := func(label string, act *Box, rpf bool) {
				t.Helper()
				eventually(t, 20*time.Second, label+": the active's gate open", func() bool {
					out, _ := act.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
					return strings.Contains(out, "ipv4") && strings.Contains(out, "ipv6")
				})
				for _, fam := range []string{"-4", "-6"} {
					p.host.Try("ip", fam, "neigh", "flush", "dev", "e0")
				}
				rpfBefore := namedCounter(act, "p_rpf_LAN")
				ping := func(from *NS, to string, extra ...string) (string, bool) {
					args := append([]string{"-c", "3", "-i", "0.2", "-W", "1"}, extra...)
					args = append(args, to)
					if strings.Contains(to, ":") {
						args = append([]string{"-6"}, args...)
					}
					out, err := from.Try("ping", args...)
					return out, pingAll(out, err)
				}
				for _, c := range []struct{ v4, v6 string }{{"198.51.100.10", "2001:db8:2::10"}} {
					for _, to := range []string{c.v4, c.v6} {
						if out, ok := ping(p.host, to); !ok {
							t.Errorf("%s: positive control: the host does not reach the server's %s: %s", label, to, out)
						}
					}
				}
				// The legitimate pings did not meet rpf.
				if n := namedCounter(act, "p_rpf_LAN"); rpf && n != rpfBefore {
					t.Errorf("%s: rpf=strict counted %d packets of the host's own pings (from %d)", label, n-rpfBefore, rpfBefore)
				}
				// The drop by in-interface=lan0.
				for _, to := range []string{"198.51.100.11", "2001:db8:2::11"} {
					if out, ok := ping(p.host, to); ok || strings.Contains(out, " bytes from ") {
						t.Errorf("%s: the drop row by in-interface=lan0 let the host reach %s: %s", label, to, out)
					}
				}
				// The routing rule on lan0: prohibit, which the kernel tells the host.
				for _, to := range []string{"198.51.100.12", "2001:db8:2::12"} {
					out, _ := ping(p.host, to)
					if strings.Contains(out, " bytes from ") || !strings.Contains(strings.ToLower(out), "prohibited") && !strings.Contains(out, "Packet filtered") {
						t.Errorf("%s: the routing rule on lan0 did not prohibit %s: %s", label, to, out)
					}
				}
				// Strict rpf: a source the box routes by the WAN, sent by the host, is dropped and counted.
				for _, s := range []struct{ src, dst string }{{"198.51.100.77", "198.51.100.10"}, {"2001:db8:2::77", "2001:db8:2::10"}} {
					if !rpf {
						break
					}
					if strings.Contains(s.src, ":") {
						p.host.Try("ip", "-6", "addr", "add", s.src+"/128", "dev", "e0", "nodad")
					} else {
						p.host.Try("ip", "addr", "add", s.src+"/32", "dev", "e0")
					}
					before := namedCounter(act, "p_rpf_LAN")
					srvSeen := capture(t, p.server, "e0", "icmp or icmp6")
					ping(p.host, s.dst, "-I", s.src)
					time.Sleep(500 * time.Millisecond)
					lines := srvSeen()
					after := namedCounter(act, "p_rpf_LAN")
					if after-before < 3 {
						t.Errorf("%s: rpf=strict counted %d of 3 packets from %s, a source routed by the WAN", label, after-before, s.src)
					}
					for _, l := range lines {
						if strings.Contains(l, s.src+" >") {
							t.Errorf("%s: a packet from %s reached the server past rpf=strict: %s", label, s.src, l)
							break
						}
					}
					if strings.Contains(s.src, ":") {
						p.host.Try("ip", "-6", "addr", "del", s.src+"/128", "dev", "e0")
					} else {
						p.host.Try("ip", "addr", "del", s.src+"/32", "dev", "e0")
					}
				}
				// The clamp: the MSS in the host's SYN as the server receives it.
				for _, to := range []string{"198.51.100.10", "2001:db8:2::10"} {
					seen := captureFlags(t, p.server, "e0", "tcp", "-v")
					args := []string{"-z", "-w", "1", to, "9"}
					if strings.Contains(to, ":") {
						args = append([]string{"-6"}, args...)
					}
					p.host.Try("nc", args...)
					time.Sleep(500 * time.Millisecond)
					got := strings.Join(seen(), "\n")
					if m := vmacMSSRE.FindStringSubmatch(got); m == nil || m[1] != "1200" {
						t.Errorf("%s: the host's SYN to %s reached the server with %v, want mss 1200 from clamp-interface=lan0:\n%s", label, to, m, firstLines(strings.Split(got, "\n"), 6))
					}
				}
				// The return path's mark on a connection that arrived by the WAN's virtual address.
				for _, c := range []struct{ vip, l3, proto string }{{"198.51.100.1", "ipv4", "icmp"}, {"2001:db8:2::1", "ipv6", "icmpv6"}} {
					act.NS.Try("conntrack", "-D", "-f", c.l3, "-p", c.proto, "-d", c.vip)
					ping(p.server, c.vip)
					out, _ := act.NS.Try("conntrack", "-L", "-f", c.l3, "-p", c.proto, "-d", c.vip)
					if m := ctMarkRE.FindStringSubmatch(out); m == nil {
						t.Errorf("%s: no connection to %s in conntrack: %s", label, c.vip, out)
					} else if v, _ := strconv.ParseUint(m[1], 10, 32); uint32(v)&fw.CTReturnMask == 0 {
						t.Errorf("%s: the connection to %s that came in by wan0 has mark %#x, with no return slot (mask %#x): %s", label, c.vip, v, fw.CTReturnMask, out)
					}
				}
				// The flowtable's devices.
				ft, _ := act.NS.Try("nft", "list", "flowtable", "inet", "flintwall", "ft")
				want := []string{"lan0", "wan0"}
				if mode.vmac {
					want = append(want, "fwv1-4", "fwv1-6", "fwv2-4", "fwv2-6")
				}
				for _, d := range want {
					if !regexp.MustCompile(`devices = \{[^}]*\b` + regexp.QuoteMeta(d) + `\b`).MatchString(ft) {
						t.Errorf("%s: the flowtable does not hold %s: %s", label, d, ft)
					}
				}
			}
			// First without rpf, so each row's own check is not hidden by rpf dropping everything.
			check("A active, rpf off", p.a, false)
			y := p.a.Begin()
			y.Set("/firewall/zone", "LAN", obj{"rpf": "strict"})
			applied(t, y.commitAcked())
			for _, b := range []*Box{p.a, p.b} {
				eventually(t, 60*time.Second, b.NS.Name+" has rpf=strict on the LAN", func() bool {
					rs, _ := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "raw_pre")
					return strings.Contains(rs, "p_rpf_LAN")
				})
			}
			check("A active, rpf strict", p.a, true)
			plannedFailover(t, p.a)
			p.waitRoles(t, "fault", "active")
			p.a.do("POST", "/rest/system/ha/action/clear-failover", "", obj{})
			p.waitRoles(t, "standby", "active")
			time.Sleep(8 * time.Second)
			check("B active, rpf strict", p.b, true)
		})
	}
}

var (
	vmacMSSRE  = regexp.MustCompile(`mss (\d+)`)
	ctMarkRE   = regexp.MustCompile(`mark=(\d+)`)
	counterPkt = regexp.MustCompile(`packets (\d+)`)
)

// namedCounter reads a named counter of the firewall's table, -1 if it can't.
func namedCounter(b *Box, name string) int {
	out, err := b.NS.Try("nft", "list", "counter", "inet", "flintwall", name)
	m := counterPkt.FindStringSubmatch(out)
	if err != nil || m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// T-HA-11 (A-3177): router advertisements on a LAN whose IPv6 instance has a virtual MAC. E-HA-7 has
// them come from the instance's link-local VIP, fe80::1, so the hosts' default router moves at a
// failover. A host that takes its router from the advertisements: what it receives (source address and
// source MAC, read from the wire), its default route, and its traffic through it, before and after a
// failover. The standby sends none. The control is the pair without use-vmac, where the advertisements
// come from the active's own MAC.
func TestHAVMACRouterAdverts(t *testing.T) {
	for _, mode := range []struct {
		name string
		vmac bool
	}{{"control-real-mac", false}, {"vmac", true}} {
		t.Run(mode.name, func(t *testing.T) {
			p := newHAPair(t, obj{"conntrack-sync": false})
			// The host takes its router from the advertisements alone.
			p.host.Try("ip", "-6", "route", "del", "default")
			p.host.Run("sysctl", "-qw", "net.ipv6.conf.e0.accept_ra=1", "net.ipv6.conf.e0.forwarding=0")
			x := p.a.Begin()
			if mode.vmac {
				for _, i := range vmacInsts {
					x.Set("/system/ha/vrrp", i.name, obj{"use-vmac": true})
				}
			}
			x.Set("/system/ha", "", obj{"active-only": []string{"/ipv6/nd:lan0"}})
			// A default route, so the advertisements carry a router lifetime (with none it is 0, RFC 7084).
			x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:2::10"}})
			x.Add("/ipv6/nd", obj{"interface": "lan0", "advertise": true, "ra-interval": "3-4", "ra-src-address": []string{"fe80::1"}})
			applied(t, x.commitAcked())
			if mode.vmac {
				for _, b := range []*Box{p.a, p.b} {
					eventually(t, 60*time.Second, b.NS.Name+" has the macvlans", func() bool { return b.NS.Has("fwv1-6") })
				}
			}
			p.waitRoles(t, "active", "standby")
			lan6 := vmacInsts[1]
			check := func(label string, act, stby *Box) {
				t.Helper()
				wantMAC := mac(act, "lan0")
				if mode.vmac {
					wantMAC = lan6.virtualMAC()
				}
				hostSeen := captureFlags(t, p.host, "e0", "icmp6 and ip6[40] == 134", "-e")
				stbySent := captureFlags(t, stby.NS, "lan0", "icmp6 and ip6[40] == 134", "-e", "-Q", "out")
				// The interval (3 to 4 s) sends at least two in 9 s.
				time.Sleep(9 * time.Second)
				got := hostSeen()
				sent := stbySent()
				var ras []string
				for _, l := range got {
					if strings.Contains(l, "router advertisement") {
						ras = append(ras, strings.TrimSpace(l))
					}
				}
				t.Logf("%s: advertisements the host received:\n%s", label, firstLines(ras, 6))
				if len(ras) == 0 {
					t.Errorf("%s: the host received no router advertisement in 9 s:\n%s", label, firstLines(got, 10))
				}
				for _, l := range ras {
					if !strings.HasPrefix(strings.Fields(l + " x")[1], wantMAC) || !strings.Contains(l, "fe80::1 >") {
						t.Errorf("%s: an advertisement not from fe80::1 at %s: %s", label, wantMAC, l)
					}
				}
				for _, l := range sent {
					if strings.Contains(l, "router advertisement") || strings.Contains(l, "ICMP6") {
						t.Errorf("%s: the standby sent an advertisement on lan0: %s", label, l)
					}
				}
				var route string
				for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
					if route, _ = p.host.Try("ip", "-6", "route", "show", "default"); strings.Contains(route, "via fe80::1 dev e0") && strings.Contains(route, "proto ra") {
						break
					}
				}
				if !strings.Contains(route, "via fe80::1 dev e0") || !strings.Contains(route, "proto ra") {
					sys, _ := p.host.Try("sh", "-c", "sysctl -a 2>/dev/null | grep -E 'ipv6.conf.(all|e0).(forwarding|accept_ra|accept_ra_defrtr|disable_ipv6)'; ip -6 route; ip -6 addr show dev e0")
					one := captureFlags(t, p.host, "e0", "icmp6 and ip6[40] == 134", "-v")
					time.Sleep(5 * time.Second)
					t.Errorf("%s: the host's default route is %q, want one via fe80::1 from an advertisement\n%s\n%s", label, route, sys, firstLines(one(), 20))
				}
				if got := strings.ToLower(p.host.neigh("-6", "e0")["fe80::1"].Lladdr); got != "" && got != wantMAC {
					t.Errorf("%s: the host's entry for fe80::1 is %s, want %s", label, got, wantMAC)
				}
				out, err := p.host.Try("ping", "-6", "-c", "3", "-i", "0.2", "-W", "1", "2001:db8:2::10")
				if !pingAll(out, err) {
					t.Errorf("%s: the host does not reach the server by the advertised router: %s", label, out)
				}
			}
			time.Sleep(5 * time.Second)
			check("A active", p.a, p.b)
			plannedFailover(t, p.a)
			p.waitRoles(t, "fault", "active")
			p.a.do("POST", "/rest/system/ha/action/clear-failover", "", obj{})
			p.waitRoles(t, "standby", "active")
			time.Sleep(5 * time.Second)
			check("B active", p.b, p.a)
		})
	}
}
