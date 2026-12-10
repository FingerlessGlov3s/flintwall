//go:build linux

package nettest

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-MWAN-11 (FLUSH-2, A-1751). Translation on the backup WAN only, the owner's supported setup:
// WAN1's provider prefix used on the LAN untranslated (its routed-prefix), NPTv6 of it to WAN2's
// prefix on WAN2, and IPv4 masqueraded on both. A UDP flow from the LAN on each family, one source
// port, asked every 300 ms as a phone's registration is, through a failover to WAN2 and back. Each
// ISP drops a source that isn't its customer's, and the far host answers with the source it saw, so
// an answer says both the way and the mapping.
//
// With flush-on-withdraw at its default the flow moves to WAN2 with WAN2's mapping, NPTv6 on IPv6 and
// masquerade on IPv4, and back to WAN1 untranslated and masqueraded by WAN1; nothing reaches an ISP
// with another's source, and the WAN guard counts nothing. The control is the same with
// flush-on-withdraw=no, which leaves the flows on their old mappings: the guard then drops and
// counts, under the WAN the source belongs to, what would have leaked, both ways, both families. On
// IPv4 the control uses a source-nat to each WAN's fixed address, as the kernel moves a masqueraded
// flow by itself and so leaves nothing to count.
func TestMultiWANFailoverEndsFlowsBothWays(t *testing.T) {
	l := newMWLab(t, mwOpts{prefix1: true})
	ids := map[string]string{}
	for _, f := range both {
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
		serve(t, l.core, "udp", joinPort(mwFar(f), 7001), "whoami")
	}
	// IPv6: no translation on WAN1, whose provider's prefix the LAN uses, and NPTv6 to WAN2's on WAN2.
	l.x.Del("/firewall/nat", l.nat["ipv6"])
	l.x.Add("/firewall/nat", obj{"family": "ipv6", "action": "nptv6", "out-interface": "wan2", "inside-prefix": "2001:db8:1001::/64", "outside-prefix": "2001:db8:a2:1::/64", "name": "npt-wan2"})
	l.x.Add("/ipv6/settings/interface", obj{"interface": "wan1", "routed-prefix": []string{"2001:db8:1001::/64"}})
	l.x.Add("/ip/settings/interface", obj{"interface": "wan1"})
	l.x.Add("/ip/settings/interface", obj{"interface": "wan2"})
	l.x.Commit()
	lan := func(f family) string { return f.pick("10.1.0.2", "2001:db8:1001::2") }
	// way names the way out and the mapping from the source the far host saw.
	way := func(f family, seen string) string {
		switch seen {
		case "":
			return "none"
		case mwWAN1v4:
			return "wan1"
		case mwWAN2v4, "2001:db8:a2:1::2":
			return "wan2"
		case lan(f):
			return "wan1" // untranslated: only WAN1's ISP takes the LAN's prefix
		}
		return "other " + seen
	}
	udp := func(f family, port int) string {
		return way(f, ask(t, l.lan.ns, "udp", joinPort(mwFar(f), 7001), joinPort(lan(f), port), 0))
	}
	waitRoute := func(what, reason string) {
		for _, f := range both {
			f := f
			eventually(t, 45*time.Second, what+", "+f.name, func() bool {
				return l.b.Status(f.route(), ids[f.name])["inactive-reason"] == reason
			})
		}
	}
	guard := func(dev string) int {
		st := l.b.Status("/ip/settings/interface", dev)
		return num(st["wan-guard-dropped"])
	}
	// The kernel's own count, to hold the status to.
	nftGuard := func(dev string) int {
		out, err := l.b.NS.Try("nft", "list", "counter", "inet", "flintwall", "wan_guard_"+dev)
		if err != nil {
			return -1
		}
		m := nftPackets.FindStringSubmatch(out)
		if m == nil {
			return -1
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	// over asks each family's flow for 6 s and says which ways answered, with the drops by the ISPs
	// and the guard meanwhile.
	type tally struct {
		ways                       map[string]map[string]int
		isp1, isp2, guard1, guard2 int
	}
	over := func(port int) tally {
		r := tally{ways: map[string]map[string]int{"ipv4": {}, "ipv6": {}}}
		i1, i2, g1, g2 := spoofDrops(t, l.isp1), spoofDrops(t, l.isp2), guard("wan1"), guard("wan2")
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			for _, f := range both {
				r.ways[f.name][udp(f, port)]++
			}
		}
		r.isp1, r.isp2, r.guard1, r.guard2 = spoofDrops(t, l.isp1)-i1, spoofDrops(t, l.isp2)-i2, guard("wan1")-g1, guard("wan2")-g2
		return r
	}
	start := func(what string, port int, want string) {
		t.Helper()
		for _, f := range both {
			f := f
			got := ""
			if !poll(40*time.Second, func() bool { got = udp(f, port); return got == want }) {
				l.dump(t)
				t.Fatalf("%s, %s: the UDP flow from port %d starts by %s, wanted %s", what, f.name, port, got, want)
			}
		}
	}

	start("all up", 40000, "wan1")
	if g := l.b.NS.IP("-6", "rule", "show"); !strings.Contains(g, "from 2001:db8:1001::/64") {
		t.Fatalf("WAN1's routed prefix has no source rule to begin with:\n%s", g)
	}
	// The guard knows each WAN's own addresses from the kernel, not only its prefixes and NAT targets,
	// read from the chain the kernel has.
	if g, _ := l.b.NS.Try("nft", "list", "chain", "inet", "flintwall", "wan_guard"); !strings.Contains(g, mwWAN1v4) || !strings.Contains(g, mwWAN1v6) || !strings.Contains(g, mwWAN2v4) || !strings.Contains(g, mwWAN2v6) {
		t.Errorf("the WAN guard doesn't hold each WAN's own addresses:\n%s", g)
	}
	// Failover: the flows move to WAN2's mapping, and nothing leaks.
	restore := mwCut(t, l.isp1, "up1")
	waitRoute("WAN1 silent: its default withdrawn", "check-failed")
	got := over(40000)
	t.Logf("failover: answered by %v; dropped by ISP1 %d, ISP2 %d; guard wan1 %d, wan2 %d", got.ways, got.isp1, got.isp2, got.guard1, got.guard2)
	for _, f := range both {
		if got.ways[f.name]["wan2"] == 0 {
			t.Errorf("failover, %s: the flow never moved to WAN2: %v", f.name, got.ways[f.name])
		}
	}
	if got.isp2 != 0 || got.guard1 != 0 || got.guard2 != 0 {
		t.Errorf("failover: ISP2 dropped %d with another's source, the guard %d for WAN1's and %d for WAN2's: wanted none", got.isp2, got.guard1, got.guard2)
	}
	if st := l.b.Status("/ipv6/route", ids["ipv6"]); !strings.Contains(fmt.Sprint(st["last-flush"]), "2001:db8:1001::/64") {
		t.Errorf("failover: the IPv6 default's last-flush doesn't name WAN1's prefix: %v", st["last-flush"])
	}
	if strings.Contains(l.b.NS.IP("-6", "rule", "show"), "from 2001:db8:1001::/64") {
		t.Errorf("failover: WAN1's routed prefix still has its source rule:\n%s", l.b.NS.IP("-6", "rule", "show"))
	}
	// A flow started during the failover, for the way back.
	start("WAN1 out", 40001, "wan2")
	restore()
	waitRoute("WAN1 back: its default in", "")
	got = over(40001)
	t.Logf("back: answered by %v; dropped by ISP1 %d, ISP2 %d; guard wan1 %d, wan2 %d", got.ways, got.isp1, got.isp2, got.guard1, got.guard2)
	for _, f := range both {
		if got.ways[f.name]["wan1"] == 0 {
			t.Errorf("back, %s: the flow started on WAN2 never moved to WAN1: %v", f.name, got.ways[f.name])
		}
	}
	if got.isp1 != 0 || got.guard1 != 0 || got.guard2 != 0 {
		t.Errorf("back: ISP1 dropped %d with another's source, the guard %d for WAN1's and %d for WAN2's: wanted none", got.isp1, got.guard1, got.guard2)
	}
	if st := l.b.Status("/ipv6/route", ids["ipv6"]); !strings.Contains(fmt.Sprint(st["last-flush"]), "npt-wan2") {
		t.Errorf("back: the IPv6 default's last-flush doesn't name the NPTv6 rule: %v", st["last-flush"])
	}
	if g1, g2 := guard("wan1"), guard("wan2"); g1 != 0 || g2 != 0 || nftGuard("wan1") != 0 || nftGuard("wan2") != 0 {
		t.Errorf("the guard counted with the flush on: status %d %d, the kernel's %d %d", g1, g2, nftGuard("wan1"), nftGuard("wan2"))
	}

	// The control: flush-on-withdraw=no, and on IPv4 a fixed source-nat on each WAN.
	x := l.b.Begin()
	for _, f := range both {
		x.Set(f.route(), ids[f.name], obj{"flush-on-withdraw": false})
	}
	for _, w := range []struct{ dev, to string }{{"wan1", mwWAN1v4}, {"wan2", mwWAN2v4}} {
		x.AddBefore("/firewall/nat", l.nat["ipv4"], obj{"family": "ipv4", "action": "source-nat", "out-interface": w.dev,
			"src-address": []string{"10.1.0.0/24"}, "to-addresses": w.to, "name": "fixed-" + w.dev})
	}
	x.Commit()
	start("the control", 40002, "wan1")
	restore = mwCut(t, l.isp1, "up1")
	waitRoute("the control: WAN1's default withdrawn", "check-failed")
	got = over(40002)
	t.Logf("the control, failover: answered by %v; dropped by ISP1 %d, ISP2 %d; guard wan1 %d, wan2 %d", got.ways, got.isp1, got.isp2, got.guard1, got.guard2)
	// With nothing ended, each flow keeps WAN1's mapping and leaves by WAN2 with WAN1's source: the
	// guard drops it, so ISP2 never sees it, and it never answers.
	if got.guard1 == 0 || got.ways["ipv4"]["wan2"] != 0 || got.ways["ipv6"]["wan2"] != 0 {
		t.Errorf("the control, failover: the guard should drop the flows' packets with WAN1's source, %d dropped, %v. The zero above can't be told from nothing", got.guard1, got.ways)
	}
	if got.isp2 != 0 {
		t.Errorf("the control, failover: %d packets with another's source reached ISP2 past the guard", got.isp2)
	}
	if n := nftGuard("wan1"); n < got.guard1 {
		t.Errorf("the control: status says %d dropped for WAN1's source, the kernel's counter %d", got.guard1, n)
	}
	start("the control, WAN1 out", 40003, "wan2")
	restore()
	waitRoute("the control: WAN1's default back", "")
	got = over(40003)
	t.Logf("the control, back: answered by %v; dropped by ISP1 %d, ISP2 %d; guard wan1 %d, wan2 %d", got.ways, got.isp1, got.isp2, got.guard1, got.guard2)
	if got.guard2 == 0 || got.ways["ipv4"]["wan1"] != 0 || got.ways["ipv6"]["wan1"] != 0 {
		t.Errorf("the control, back: the guard should drop the flows' packets with WAN2's source, %d dropped, %v", got.guard2, got.ways)
	}
	if got.isp1 != 0 {
		t.Errorf("the control, back: %d packets with another's source reached ISP1 past the guard", got.isp1)
	}
}
