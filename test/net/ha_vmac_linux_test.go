//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A-3023: use-vmac works. A pair with the virtual MAC on the macvlan keepalived makes, on both
// families, with the adverts on the macvlan and with them on the parent (vmac-xmit-base), fails over
// both ways with traffic through the virtual addresses. Everything is read from the kernel and from
// the wire, never from the product's own account of itself.
//
// What the lab must show, each from the kernel's side:
//   - the macvlan carries the RFC 9568 virtual MAC (00-00-5E-00-01-VRID for IPv4, 00-00-5E-00-02-VRID
//     for IPv6), worked out here, on both boxes;
//   - the active holds the virtual addresses on the macvlan, the standby none, and the parent none;
//   - a host's neighbour entry for the gateway is the virtual MAC, and stays it across a failover;
//   - the host reaches the server through the gateway, both ways, both families, before and after;
//   - the firewall's unzoned drops counted nothing (the adverts and the traffic met a zone);
//   - the adverts' source on IPv6 is a link-local address the peer's rows accept.
//
// The control is the same pair with real MACs: the host's entry is the active's own MAC and moves
// at a failover, so a test that read only "traffic flows" could not tell the two apart.

type vmacInst struct {
	name, iface string
	vrid        int
	fam         int
	vips        []string
}

var vmacInsts = []vmacInst{
	{"lan4", "lan0", 1, 4, []string{"192.0.2.1"}},
	{"lan6", "lan0", 1, 6, []string{"fe80::1", "2001:db8:1::1"}},
	{"wan4", "wan0", 2, 4, []string{"198.51.100.1"}},
	{"wan6", "wan0", 2, 6, []string{"fe80::1", "2001:db8:2::1"}},
}

func (i vmacInst) macvlan() string { return fmt.Sprintf("fwv%d-%d", i.vrid, i.fam) }

// virtualMAC is the RFC's: 00-00-5E-00-01-{VRID} for IPv4, 00-00-5E-00-02-{VRID} for IPv6.
func (i vmacInst) virtualMAC() string {
	return fmt.Sprintf("00:00:5e:00:0%d:%02x", map[int]int{4: 1, 6: 2}[i.fam], i.vrid)
}

// vmacSourceRE is a tcpdump -e line of a frame sent from an RFC 9568 virtual MAC.
var vmacSourceRE = regexp.MustCompile(`^\d\d:\d\d:\d\d\.\d+ 00:00:5e:00:0[12]:[0-9a-f]{2} >`)

var unzonedRE = regexp.MustCompile(`counter (p_unzoned_\w+) \{\s+packets (\d+)`)

// unzoned reads the firewall's unzoned-drop counters.
func unzoned(b *Box) map[string]int {
	out := map[string]int{}
	txt, _ := b.NS.Try("nft", "list", "counters", "inet", "flintwall")
	for _, m := range unzonedRE.FindAllStringSubmatch(txt, -1) {
		n, _ := strconv.Atoi(m[2])
		out[m[1]] = n
	}
	return out
}

func TestHAVMAC(t *testing.T) {
	for _, mode := range []struct {
		name       string
		vmac, base bool
	}{{"control-real-mac", false, false}, {"vmac", true, false}, {"vmac-xmit-base", true, true}} {
		t.Run(mode.name, func(t *testing.T) {
			p := newHAPair(t, obj{"conntrack-sync": false})
			if mode.vmac {
				x := p.a.Begin()
				for _, i := range vmacInsts {
					x.Set("/system/ha/vrrp", i.name, obj{"use-vmac": true, "vmac-xmit-base": mode.base})
				}
				applied(t, x.commitAcked())
				eventually(t, 60*time.Second, "both boxes have the macvlans", func() bool {
					for _, b := range []*Box{p.a, p.b} {
						for _, i := range vmacInsts {
							if !b.NS.Has(i.macvlan()) {
								return false
							}
						}
					}
					return true
				})
				p.waitRoles(t, "active", "standby")
			}
			vif := func(i vmacInst) string {
				if mode.vmac {
					return i.macvlan()
				}
				return i.iface
			}
			// the host's and the server's view of the gateway
			gwMAC := func(b *Box, i vmacInst) string {
				if mode.vmac {
					return i.virtualMAC()
				}
				return mac(b, i.iface)
			}
			check := func(t *testing.T, label string, act, stby *Box) {
				t.Helper()
				// Roles, from the daemon's own account, then the kernel's.
				p.waitRoles2(t, act, stby)
				// New connections pass once the takeover gate is open, which follows the role by a moment.
				eventually(t, 20*time.Second, label+": the active's gate open", func() bool {
					out, _ := act.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
					return strings.Contains(out, "ipv4") && strings.Contains(out, "ipv6")
				})
				for _, i := range vmacInsts {
					for _, v := range i.vips {
						if !hasVIP(act, vif(i), v) {
							t.Errorf("%s: the active has no %s on %s; it has %v", label, v, vif(i), act.NS.Addrs(vif(i)))
						}
						if hasVIP(stby, vif(i), v) {
							t.Errorf("%s: the standby has %s on %s", label, v, vif(i))
						}
						if mode.vmac && hasVIP(act, i.iface, v) {
							t.Errorf("%s: the active has %s on its parent %s too", label, v, i.iface)
						}
					}
					if mode.vmac {
						for _, b := range []*Box{p.a, p.b} {
							if got := mac(b, i.macvlan()); got != i.virtualMAC() {
								t.Errorf("%s: %s on %s has MAC %s, the RFC's is %s", label, i.macvlan(), b.NS.Name, got, i.virtualMAC())
							}
						}
					}
				}
				// The wire from before the lookups, with link-layer addresses, said only on a failure: which
				// box's port the frames to the virtual MAC took, and what each kernel sent.
				type wire struct {
					what string
					stop func() []string
				}
				var wires []wire
				for _, w := range []struct {
					ns       *NS
					dev, who string
				}{{p.host, "e0", "host"}, {p.server, "e0", "server"}, {act.NS, "lan0", "active"}, {act.NS, "wan0", "active"},
					{stby.NS, "lan0", "standby"}, {stby.NS, "wan0", "standby"}} {
					// Every frame from a virtual MAC as well: one from the standby moves the switch's entry to it.
					// The standby's are what it sends (-Q out), as its own frames are the ones looked for there;
					// a frame from the macvlan leaves through the parent, so it is seen there.
					flags := []string{"-e", "-v"}
					if w.who == "standby" {
						flags = append(flags, "-Q", "out")
					}
					wires = append(wires, wire{w.who + " " + w.dev + map[bool]string{true: " (sent)"}[w.who == "standby"],
						captureFlags(t, w.ns, w.dev, "icmp6 or arp or icmp or ether[6:4] == 0x00005e00", flags...)})
				}
				failed := false
				// The hosts learn the gateway from a fresh lookup.
				for _, h := range []struct {
					ns  *NS
					lan bool
				}{{p.host, true}, {p.server, false}} {
					h.ns.Try("ip", "-4", "neigh", "flush", "dev", "e0")
					h.ns.Try("ip", "-6", "neigh", "flush", "dev", "e0")
				}
				lan4, lan6, wan4, wan6 := vmacInsts[0], vmacInsts[1], vmacInsts[2], vmacInsts[3]
				// Traffic through the gateway, both families: the host reaches the server, and the replies
				// come back through the same gateway. The control is the other way, which the policy
				// denies (LAN to WAN only): it must fail in every mode, or a pass above proves nothing.
				for _, c := range []struct {
					what string
					from *NS
					to   string
					ok   bool
				}{
					{"IPv4 host to server", p.host, "198.51.100.10", true}, {"IPv6 host to server", p.host, "2001:db8:2::10", true},
					{"IPv4 server to host (denied by policy)", p.server, "192.0.2.10", false}, {"IPv6 server to host (denied by policy)", p.server, "2001:db8:1::10", false},
				} {
					args := []string{"-c", "3", "-i", "0.2", "-W", "1", c.to}
					if strings.Contains(c.to, ":") {
						args = append([]string{"-6"}, args...)
					}
					out, err := c.from.Try("ping", args...)
					if got := pingAll(out, err); got != c.ok {
						if c.ok {
							failed = true
							t.Logf("%s: %s: the ping: %s", label, c.what, out)
							// What the kernels say, for whoever reads the failure.
							// Each family's own devices and filters: an IPv6 failure read with IPv4's shows nothing.
							v6 := strings.Contains(c.to, ":")
							fam, icmp, srvFilter := "-4", "icmp", "icmp or arp"
							devs := []string{"lan0", "wan0", "fwv1-4", "fwv2-4"}
							if v6 {
								fam, icmp, srvFilter = "-6", "icmp6", "icmp6"
								devs = []string{"lan0", "wan0", "fwv1-6", "fwv2-6"}
							}
							var stops []func() []string
							for _, d := range devs {
								stops = append(stops, capture(t, act.NS, d, icmp))
							}
							srvSeen := capture(t, p.server, "e0", srvFilter)
							again := p.host.Ping(c.to)
							ten, _ := p.host.Try("ping", "-c", "10", "-i", "0.2", "-W", "1", "-n", c.to)
							t.Logf("ten pings from the host: %s", ten)
							time.Sleep(2 * time.Second)
							for i, d := range devs {
								t.Logf("%s: icmp on %s: %s", label, d, firstLines(stops[i](), 8))
							}
							cmds := [][]string{{"ip", "-4", "route", "get", "198.51.100.10", "from", "192.0.2.10", "iif", "fwv1-4"}, {"ip", "-4", "route", "get", "192.0.2.10", "from", "198.51.100.10", "iif", "fwv2-4"}, {"sh", "-c", "sysctl -a 2>/dev/null | grep -E 'ipv4.conf.(all|lan0|wan0|fwv[12]-4).(rp_filter|arp_ignore|forwarding)'"}, {"sh", "-c", "nft list counters inet flintwall | grep -B1 -E 'packets [1-9]'"}, {"nft", "list", "tables"}, {"sh", "-c", "nft list ruleset | grep -v '^$' | awk '/^table/{p=($3!=\"flintwall\")} p'"}}
							if v6 {
								cmds = append(cmds, [][]string{{"ip", "-6", "route", "get", "2001:db8:2::10", "from", "2001:db8:1::10", "iif", "fwv1-6"},
									{"ip", "-6", "route", "get", "2001:db8:1::10", "from", "2001:db8:2::10", "iif", "fwv2-6"},
									{"sh", "-c", "sysctl -a 2>/dev/null | grep -E 'ipv6.conf.(all|lan0|wan0|fwv[12]-6).(forwarding|disable_ipv6|accept_dad|addr_gen_mode|ndisc_notify)'"},
									{"ip", "-6", "neigh"}, {"ip", "-d", "link", "show", "fwv1-6"}, {"ip", "-d", "link", "show", "fwv2-6"}}...)
							}
							for _, b := range []*Box{p.a, p.b} {
								o, _ := b.NS.Try("sh", "-c", "ip -6 addr show dev fwv1-6; ip -6 addr show dev fwv2-6; ip -6 addr show dev lan0; ip -6 addr show dev wan0")
								t.Logf("%s: %s's IPv6 addresses: %s", label, b.NS.Name, o)
							}
							for _, cmd := range cmds {
								o, _ := act.NS.Try(cmd[0], cmd[1:]...)
								t.Logf("%s on the active: %v: %s", label, cmd, o)
							}
							t.Logf("ping again: %v", again)
							time.Sleep(time.Second)
							t.Logf("server's wire: %s", firstLines(srvSeen(), 12))
							for _, h := range []*NS{p.host, p.server} {
								so, _ := h.Try("sh", "-c", "ip "+fam+" neigh; ip "+fam+" route; ip -s link show e0")
								t.Logf("%s: %s", h.Name, so)
							}
							for _, br := range []*NS{p.lan, p.wan} {
								o, _ := br.Try("bridge", "fdb", "show", "br", "br0")
								t.Logf("%s's table, the virtual MACs: %s; ports: A %s, B %s", br.Name, matchLines(o, "00:00:5e"), mac(p.a, "lan0"), mac(p.b, "lan0"))
							}
						}
						t.Errorf("%s: %s: replies from %s is %v, want %v", label, c.what, c.to, got, c.ok)
					}
				}
				for _, w := range wires {
					lines := w.stop()
					if failed {
						t.Logf("%s: the wire on the %s from before the lookups:\n%s", label, w.what, firstLines(lines, 60))
					}
					// The active answers ARP for the virtual address, from the gateway's MAC (the virtual one, or
					// the active's own in the control): the hosts flushed their entries, so their lookups had to
					// be answered by the active's kernel, through the arp table's row (A-3110).
					for _, h := range []struct {
						what, vip string
						inst      vmacInst
					}{{"host e0", "192.0.2.1", lan4}, {"server e0", "198.51.100.1", wan4}} {
						if w.what != h.what {
							continue
						}
						reply := "Reply " + h.vip + " is-at " + gwMAC(act, h.inst) + ","
						if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, reply) }) {
							t.Errorf("%s: the %s saw no ARP reply %q: the active must answer ARP for the virtual address:\n%s", label, w.what, reply, firstLines(matchAll(lines, "ARP"), 12))
						}
					}
					// The standby sends nothing from a virtual MAC: a frame from it moves the switch's entry
					// for the MAC to the standby's port, and the hosts' traffic to the gateway goes there
					// until the active next sends (A-3096).
					if strings.HasPrefix(w.what, "standby") {
						var from []string
						for _, l := range lines {
							if vmacSourceRE.MatchString(l) {
								from = append(from, strings.TrimSpace(l))
							}
						}
						if len(from) > 0 {
							t.Errorf("%s: the standby sent %d frames from a virtual MAC on its %s:\n%s", label, len(from), w.what, firstLines(from, 8))
						}
					}
				}
				// The neighbour entries the hosts hold, which is where the virtual MAC shows.
				for _, e := range []struct {
					ns      *NS
					fam, ip string
					inst    vmacInst
					what    string
				}{
					{p.host, "-4", "192.0.2.1", lan4, "host's IPv4 gateway"}, {p.host, "-6", "fe80::1", lan6, "host's IPv6 gateway"},
					{p.server, "-4", "198.51.100.1", wan4, "server's IPv4 gateway"}, {p.server, "-6", "fe80::1", wan6, "server's IPv6 gateway"},
				} {
					got := strings.ToLower(e.ns.neigh(e.fam, "e0")[e.ip].Lladdr)
					if want := gwMAC(act, e.inst); got != want {
						t.Errorf("%s: the %s (%s) is at %q, want %s", label, e.what, e.ip, got, want)
					}
				}
				if mode.vmac {
					vmacARPCheck(t, label, p, act, stby)
				} else {
					// The control has no virtual MAC, so no arp table.
					for _, b := range []*Box{p.a, p.b} {
						if out, err := b.NS.Try("nft", "list", "table", "arp", "flintwall"); err == nil {
							t.Errorf("%s: %s has an arp table with no virtual MAC:\n%s", label, b.NS.Name, out)
						}
					}
				}
				// Nothing met the unzoned drop on either box.
				for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
					for c, n := range unzoned(b) {
						if n != 0 {
							t.Errorf("%s: %s's %s counted %d packets", label, name, c, n)
						}
					}
				}
			}
			if mode.vmac {
				// The sysctls the macvlans need, read from the kernel.
				for _, b := range []*Box{p.a, p.b} {
					eventually(t, 20*time.Second, "the macvlans' sysctls on "+b.NS.Name, func() bool {
						return b.NS.Sysctl("net.ipv4.conf.fwv1-4.arp_ignore") == "1" && b.NS.Sysctl("net.ipv4.conf.fwv1-4.rp_filter") != "1" &&
							b.NS.Sysctl("net.ipv6.conf.fwv1-6.accept_ra") == "0"
					})
				}
			}
			// Whatever the firewall counted while the pair was being set up, before the macvlans had their
			// zone and their settings, is said and cleared: the checks are for what comes after.
			for name, b := range map[string]*Box{"A": p.a, "B": p.b} {
				t.Logf("%s's unzoned drops during setup: %v", name, unzoned(b))
				b.NS.Run("nft", "reset", "counters", "inet", "flintwall")
			}
			// keepalived sends a second batch of gratuitous ARPs garp-delay (5 s) after it takes the active
			// role. With the adverts on the parent (vmac-xmit-base) a first forwarded ping landing in that
			// window was lost in five of nine lab runs and in none outside it, so the first check waits it
			// out; the loss itself is unexplained.
			time.Sleep(8 * time.Second)
			if mode.vmac {
				// The parent holds the VRRP group on both boxes, from the kernel: the macvlan of a box that is
				// not master sends nothing, its reports included, and a switch that follows memberships sends
				// the adverts only to ports that joined (A-3096). With the adverts on the parent keepalived
				// joins there itself. Both families.
				for _, b := range []*Box{p.a, p.b} {
					o, _ := b.NS.Try("ip", "maddr", "show", "dev", "lan0")
					for _, g := range []string{"inet  224.0.0.18", "inet6 ff02::12"} {
						if !strings.Contains(o, g) {
							t.Errorf("%s's lan0 is not a member of %s:\n%s", b.NS.Name, strings.Fields(g)[1], o)
						}
					}
				}
			}
			check(t, "A active", p.a, p.b)
			if mode.vmac {
				// The zone sets name the macvlans, read from the kernel's table.
				for _, b := range []*Box{p.a, p.b} {
					z, _ := b.NS.Try("nft", "list", "set", "inet", "flintwall", "z_LAN")
					zw, _ := b.NS.Try("nft", "list", "set", "inet", "flintwall", "z_WAN")
					for _, n := range []string{"fwv1-4", "fwv1-6"} {
						if !strings.Contains(z, `"`+n+`"`) {
							t.Errorf("%s is not in z_LAN: %s", n, z)
						}
					}
					for _, n := range []string{"fwv2-4", "fwv2-6"} {
						if !strings.Contains(zw, `"`+n+`"`) {
							t.Errorf("%s is not in z_WAN: %s", n, zw)
						}
					}
				}
				// The status says where the addresses are.
				for _, i := range vmacInsts {
					st := p.a.Status("/system/ha/vrrp", i.name)
					if want := i.macvlan() + " (" + i.virtualMAC() + ")"; fmt.Sprint(st["vmac-interface"]) != want {
						t.Errorf("%s's vmac-interface is %v, want %q", i.name, st["vmac-interface"], want)
					}
					for _, v := range i.vips {
						if !strings.Contains(fmt.Sprint(st["vip"]), v+": present") {
							t.Errorf("%s's status of %s is %v", i.name, v, st["vip"])
						}
					}
				}
			} else if st := p.a.Status("/system/ha/vrrp", "lan4"); fmt.Sprint(st["vmac-interface"]) != "" && st["vmac-interface"] != nil {
				t.Errorf("control: vmac-interface is %v", st["vmac-interface"])
			}
			// The adverts' source on IPv6, from the wire and from the kernel.
			if mode.vmac && !mode.base {
				seen := capture(t, p.b.NS, "lan0", "ip6 proto 112")
				time.Sleep(2 * time.Second)
				lines := seen()
				ll := vmacLinkLocal(p.a, "fwv1-6")
				t.Logf("A's fwv1-6 link-local: %s; B's: %s; adverts on B's lan0:\n%s", ll, vmacLinkLocal(p.b, "fwv1-6"), firstLines(lines, 6))
				if ll == "" || !strings.Contains(strings.Join(lines, "\n"), ll+" >") {
					t.Errorf("no IPv6 advert from A's macvlan link-local %q", ll)
				}
				rows, _ := p.b.NS.Try("nft", "list", "chain", "inet", "flintwall", "pair_LAN.self")
				t.Logf("B's vrrp rows:\n%s", matchLines(rows, "112"))
				if ll != "" && !strings.Contains(rows, ll) && !strings.Contains(rows, "fe80::/10") {
					t.Errorf("B's rows do not list A's advert source %s", ll)
				}
			}
			// Fail over, both ways, with the same checks, and with a long flow held across the first.
			plannedFailover(t, p.a)
			p.waitRoles(t, "fault", "active")
			p.a.do("POST", "/rest/system/ha/action/clear-failover", "", obj{})
			p.waitRoles(t, "standby", "active")
			check(t, "B active", p.b, p.a)
			plannedFailover(t, p.b)
			p.waitRoles(t, "active", "fault")
			p.b.do("POST", "/rest/system/ha/action/clear-failover", "", obj{})
			p.waitRoles(t, "active", "standby")
			check(t, "A active again", p.a, p.b)
			// What each box's quiet row kept from leaving a macvlan while it was not master, for the log.
			for _, b := range []*Box{p.a, p.b} {
				o, _ := b.NS.Try("nft", "list", "counter", "inet", "flintwall", "ha-vmac-quiet")
				t.Logf("%s: %s", b.NS.Name, matchLines(o, "packets"))
			}
		})
	}
}

var arpQuietRE = regexp.MustCompile(`packets (\d+)`)

// arpQuiet reads the arp table's quiet counter, -1 if it can't be read.
func arpQuiet(b *Box) int {
	out, err := b.NS.Try("nft", "list", "counter", "arp", "flintwall", "ha-vmac-quiet-arp")
	m := arpQuietRE.FindStringSubmatch(out)
	if err != nil || m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// speakSet reads a table's speak set's elements, sorted, and whether it is there.
func speakSet(b *Box, family string) ([]string, bool) {
	out, err := b.NS.Try("nft", "list", "set", family, "flintwall", "ha_vmac_speak")
	if err != nil {
		return nil, false
	}
	var els []string
	if _, rest, ok := strings.Cut(out, "elements = {"); ok {
		rest, _, _ = strings.Cut(rest, "}")
		for _, e := range strings.Split(rest, ",") {
			if e = strings.Trim(strings.TrimSpace(e), `"`); e != "" {
				els = append(els, e)
			}
		}
	}
	slices.Sort(els)
	return els, true
}

// vmacARPCheck: the standby's kernel sends no ARP from a virtual MAC (A-3110). ARP leaves by the arp
// family's hook, which the inet quiet row never sees, so the arp table's row is what stops it. The
// standby has to be made to send ARP for the check to say anything: each box's kernel is given a
// neighbour entry in the probe state on each IPv4 macvlan, for the host or the server, which makes it
// send ARP requests from the macvlan at once, as a probe left from a box's time as active would
// (arping would not do: it sends by a packet socket, outside every hook). Both boxes get the same
// entries. The active's requests leave from the virtual MAC (the positive control: the same kernel
// path passes the row on the master), and the standby's are counted by its arp counter, which shows
// its kernel did try, and none of them reach its parent. The tables are read from the kernel too.
func vmacARPCheck(t *testing.T, label string, p *haPair, act, stby *Box) {
	t.Helper()
	// The arp table's speak set agrees with the inet one: the master's names its macvlans, the standby's none.
	all := []string{"fwv1-4", "fwv1-6", "fwv2-4", "fwv2-6"}
	for _, b := range []struct {
		box  *Box
		want []string
	}{{act, all}, {stby, nil}} {
		eventually(t, 10*time.Second, label+": the speak sets on "+b.box.NS.Name, func() bool {
			a, okA := speakSet(b.box, "arp")
			i, okI := speakSet(b.box, "inet")
			return okA && okI && slices.Equal(a, b.want) && slices.Equal(i, b.want)
		})
		rows, _ := b.box.NS.Try("nft", "list", "chain", "arp", "flintwall", "output")
		if !strings.Contains(rows, `oifname != @ha_vmac_speak counter name "ha-vmac-quiet-arp" drop`) {
			t.Errorf("%s: %s's arp table has no quiet row:\n%s", label, b.box.NS.Name, rows)
		}
	}
	lan4, wan4 := vmacInsts[0], vmacInsts[2]
	targets := []struct {
		inst       vmacInst
		parent, ip string
		peer       *NS
	}{{lan4, "lan0", "192.0.2.10", p.host}, {wan4, "wan0", "198.51.100.10", p.server}}
	actBefore, stbyBefore := arpQuiet(act), arpQuiet(stby)
	type wire struct {
		box    *Box
		parent string
		stop   func() []string
	}
	var wires []wire
	for _, b := range []*Box{act, stby} {
		for _, tg := range targets {
			wires = append(wires, wire{b, tg.parent, captureFlags(t, b.NS, tg.parent, "arp", "-e", "-Q", "out")})
		}
	}
	for _, tg := range targets {
		peerMAC, _ := tg.peer.LinkJSON("e0")["address"].(string)
		for _, b := range []*Box{act, stby} {
			b.NS.Run("ip", "neigh", "replace", tg.ip, "dev", tg.inst.macvlan(), "lladdr", strings.ToLower(peerMAC), "nud", "probe")
		}
	}
	// Unicast probes go a second apart, three of them, then broadcast ones.
	time.Sleep(4 * time.Second)
	for _, tg := range targets {
		for _, b := range []*Box{act, stby} {
			b.NS.Try("ip", "neigh", "del", tg.ip, "dev", tg.inst.macvlan())
		}
	}
	for _, w := range wires {
		lines := w.stop()
		var from []string
		for _, l := range lines {
			if vmacSourceRE.MatchString(l) {
				from = append(from, strings.TrimSpace(l))
			}
		}
		if w.box == stby {
			if len(from) > 0 {
				t.Errorf("%s: the standby sent %d ARP frames from a virtual MAC on %s:\n%s", label, len(from), w.parent, firstLines(from, 8))
			}
			continue
		}
		tg := targets[0]
		if w.parent == "wan0" {
			tg = targets[1]
		}
		want := tg.inst.virtualMAC() + " > "
		if !slices.ContainsFunc(from, func(l string) bool {
			return strings.Contains(l, want) && strings.Contains(l, "Request who-has "+tg.ip)
		}) {
			t.Errorf("%s: positive control: the active sent no ARP request for %s from %s on %s, so the standby's silence proves nothing:\n%s", label, tg.ip, tg.inst.virtualMAC(), w.parent, firstLines(lines, 8))
		}
	}
	actAfter, stbyAfter := arpQuiet(act), arpQuiet(stby)
	t.Logf("%s: ha-vmac-quiet-arp: the active %d to %d, the standby %d to %d", label, actBefore, actAfter, stbyBefore, stbyAfter)
	if stbyBefore < 0 || stbyAfter <= stbyBefore {
		t.Errorf("%s: the standby's arp quiet counter went from %d to %d: its kernel was not seen trying to send ARP", label, stbyBefore, stbyAfter)
	}
	if actBefore < 0 || actAfter != actBefore {
		t.Errorf("%s: the active's arp quiet counter went from %d to %d: the master's ARP was dropped", label, actBefore, actAfter)
	}
}

func matchAll(lines []string, sub string) []string {
	var out []string
	for _, l := range lines {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

func (p *haPair) waitRoles2(t *testing.T, act, stby *Box) {
	t.Helper()
	p.waitRoles(t, map[bool]string{true: "active", false: "standby"}[act == p.a], map[bool]string{true: "standby", false: "active"}[act == p.a])
}

// linkLocal is an interface's link-local IPv6 address, from the kernel.
func vmacLinkLocal(b *Box, dev string) string {
	for _, a := range b.NS.Addrs(dev) {
		if strings.HasPrefix(a, "fe80:") && !strings.HasPrefix(a, "fe80::1/") {
			return strings.SplitN(a, "/", 2)[0]
		}
	}
	return ""
}

func matchLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, "\n")
}
