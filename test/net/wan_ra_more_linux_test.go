//go:build linux

package nettest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Router advertisements, the rest of M7's: default-router (A-307) and every native radvd knob
// (A-303). IPv6 only, as before: IPv4 has no router advertisements.

func init() {
	coveredBy(map[string]string{
		"/ipv6/nd default-router":            "TestRADefaultRouterFollowsTheWAN",
		"/ipv6/nd ra-delay":                  "TestRADelivery",
		"/ipv6/nd unicast-only":              "TestRADelivery",
		"/ipv6/nd unrestricted-unicast":      "TestRADelivery",
		"/ipv6/nd ra-solicited-unicast":      "TestRADelivery",
		"/ipv6/nd clients":                   "TestRADelivery",
		"/ipv6/nd dns-flush-on-exit":         "TestRAShutdownKnobs",
		"/ipv6/nd dnssl-flush-on-exit":       "TestRAShutdownKnobs",
		"/ipv6/nd route-remove-on-exit":      "TestRAShutdownKnobs",
		"/ipv6/nd/prefix deprecate-on-exit":  "TestRAShutdownKnobs",
		"/ipv6/nd advertise-interval":        "TestRAPrefixFlagsAndActions",
		"/ipv6/nd ra-src-address":            "TestRAPrefixFlagsAndActions",
		"/ipv6/nd/prefix router-address":     "TestRAPrefixFlagsAndActions",
		"/ipv6/nd/prefix dhcp6-pd-preferred": "TestRAPrefixFlagsAndActions",
	})
}

// waitRAOn captures on one host until an RA satisfies ok, or fails.
func waitRAOn(t *testing.T, n *NS, dev string, d time.Duration, what string, ok func(raPacket) bool) raPacket {
	t.Helper()
	deadline := time.Now().Add(d)
	var seen int
	var last raPacket
	for time.Now().Before(deadline) {
		stop := captureRAs(t, n, dev)
		time.Sleep(time.Second)
		for _, p := range stop() {
			seen++
			last = p
			if ok(p) {
				return p
			}
		}
	}
	t.Fatalf("no RA %s on %s in %s: saw %d, last %+v", what, dev, d, seen, last)
	return raPacket{}
}

func linkLocal(t testing.TB, n *NS, dev string) string {
	t.Helper()
	var out []struct {
		AddrInfo []v6Addr `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(n.IP("-6", "-j", "addr", "show", "dev", dev, "scope", "link")), &out); err != nil {
		t.Fatal(err)
	}
	for _, l := range out {
		for _, a := range l.AddrInfo {
			if strings.HasPrefix(a.Local, "fe80::") {
				return a.Local
			}
		}
	}
	t.Fatalf("%s has no link-local address", dev)
	return ""
}

// solicit sends one router solicitation and says whether an RA came back within a second.
func solicit(n *NS, dev string) bool {
	_, err := n.Try("rdisc6", "-1", "-r", "1", "-w", "1000", dev)
	return err == nil
}

// isp is a router upstream of the box's wan0 that advertises a default route, so the box's
// kernel learns one with proto ra and loses it when the router goes, as a WAN does.
type isp struct {
	t    *testing.T
	ns   *NS
	dir  string
	cmd  *exec.Cmd
	conf string
}

func newISP(t *testing.T, b *Box) *isp {
	i := &isp{t: t, ns: newNS(t, "isp"), dir: t.TempDir()}
	veth(t, b.NS, "wan0", i.ns, "u0")
	i.ns.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	i.ns.IP("addr", "add", "2001:db8:ffff::1/64", "dev", "u0", "nodad")
	i.conf = filepath.Join(i.dir, "radvd.conf")
	os.WriteFile(i.conf, []byte("interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tRemoveAdvOnExit on;\n\tprefix 2001:db8:ffff::/64 { AdvAutonomous off; };\n};\n"), 0o644)
	t.Cleanup(i.stop)
	return i
}

func (i *isp) start() {
	i.cmd = exec.Command("ip", "netns", "exec", i.ns.Name, "radvd", "-n", "-C", i.conf, "-p", filepath.Join(i.dir, "pid"), "-m", "stderr")
	if err := i.cmd.Start(); err != nil {
		i.t.Fatal(err)
	}
}

// stop ends it with SIGTERM, so its last RA has a router lifetime of 0, as a WAN router going
// away cleanly does.
func (i *isp) stop() {
	if i.cmd == nil {
		return
	}
	i.cmd.Process.Signal(syscall.SIGTERM)
	i.cmd.Wait()
	i.cmd = nil
}

// T-RA-1 (A-307): with default-router=auto, a LAN's RAs carry a router lifetime only while the
// table its traffic uses has an IPv6 default route, read from a host's capture and its kernel.
// The default comes and goes through the kernel, from an upstream router's RAs, and the box
// follows within one RA interval. A ULA-only LAN needs nptv6 as well, a rule's table decides
// for the LAN it sends there, and always and never don't look.
func TestRADefaultRouterFollowsTheWAN(t *testing.T) {
	l := newRALab(t)
	up := newISP(t, l.b)
	host1, host2 := newNS(t, "host1"), newNS(t, "host2")
	veth(t, l.b.NS, "lan1", host1, "h1")
	veth(t, l.b.NS, "lan2", host2, "h2")
	for _, h := range []struct {
		n   *NS
		dev string
	}{{host1, "h1"}, {host2, "h2"}} {
		h.n.Run("sysctl", "-qw", "net.ipv6.conf."+h.dev+".accept_ra=1")
	}
	up.start()
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ffff::2/64", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "fd00:db8:9:1::1/64", "interface": "lan1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:6:1::1/64", "interface": "lan2"})
	tbl := x.Add("/routing/table", obj{"name": "wanb"})
	x.Add("/routing/rule", obj{"interface": "lan2", "table": tbl})
	// wanb fails closed with a terminal blackhole default, which isn't a way out.
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "type": "blackhole", "distance": 250, "routing-table": tbl})
	nd0 := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "ra-lifetime": 600, "dns": []string{"2001:db8:5:1::1"}})
	x.Add("/ipv6/nd", obj{"interface": "lan1", "ra-interval": "3-4", "ra-lifetime": 600, "dns": []string{"fd00:db8:9:1::1"}})
	x.Add("/ipv6/nd", obj{"interface": "lan2", "ra-interval": "3-4", "ra-lifetime": 600, "dns": []string{"2001:db8:6:1::1"}})
	x.Commit()
	eventually(t, 15*time.Second, "the box's default from the upstream router", func() bool {
		out, _ := l.b.NS.Try("ip", "-6", "route", "show", "default")
		return strings.Contains(out, "dev wan0") && strings.Contains(out, "proto ra")
	})
	// With the default there: lan0 advertises 600, the control, and the host takes the box as its router.
	l.waitRA(t, 20*time.Second, "with lifetime 600", func(p raPacket) bool { return p.Lifetime == 600 })
	eventually(t, 10*time.Second, "the host's default", func() bool { return strings.Contains(hostRoute(l.host, "default"), "via fe80::") })
	st := l.b.Status("/ipv6/nd", "lan0")
	if s := st["default-route"].(string); !strings.Contains(s, "main") || !strings.Contains(s, "dev wan0") || num(st["advertised-router-lifetime"]) != 600 {
		t.Errorf("status with the default: %+v", st)
	}
	// ULA-only lan1 doesn't advertise a default: nothing translates its ULA.
	waitRAOn(t, host1, "h1", 15*time.Second, "for the ULA LAN at 0", func(p raPacket) bool { return p.Lifetime == 0 && len(p.Prefixes) > 0 })
	// lan2's rule sends it to wanb, which has no default, whatever main has.
	waitRAOn(t, host2, "h2", 15*time.Second, "for lan2 at 0", func(p raPacket) bool { return p.Lifetime == 0 && len(p.Prefixes) > 0 })
	if s := l.b.Status("/ipv6/nd", "lan2")["default-route"].(string); !strings.Contains(s, "wanb") {
		t.Errorf("lan2's table: %s", s)
	}

	// The upstream router goes. Its last RA takes the box's default, and the box's next RA, within
	// one RA interval, says 0.
	stop := captureRAs(t, l.host, "h0")
	gone := time.Now()
	up.stop()
	eventually(t, 5*time.Second, "the box's default to go", func() bool {
		out, _ := l.b.NS.Try("ip", "-6", "route", "show", "default")
		return !strings.Contains(out, "dev wan0")
	})
	time.Sleep(5 * time.Second)
	var zeroAt time.Time
	for _, p := range stop() {
		if p.Lifetime == 0 && zeroAt.IsZero() && p.At.After(gone) {
			zeroAt = p.At
		}
		if p.Lifetime != 0 && !zeroAt.IsZero() {
			t.Errorf("an RA at %d after the zero one", p.Lifetime)
		}
	}
	if zeroAt.IsZero() {
		t.Fatal("no RA with lifetime 0 after the default went")
	}
	if took := zeroAt.Sub(gone); took > 5*time.Second {
		t.Errorf("the zero lifetime took %s, more than one RA interval of 4 s and a second", took)
	} else {
		t.Logf("zero router lifetime %s after the upstream router went", took.Round(10*time.Millisecond))
	}
	eventually(t, 5*time.Second, "the host's default to go", func() bool { return hostRoute(l.host, "default") == "" })
	if s := l.b.Status("/ipv6/nd", "lan0")["default-route"].(string); !strings.Contains(s, "no IPv6 default") {
		t.Errorf("status with none: %s", s)
	}

	// always ignores it, the control for the kernel's part.
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd0, obj{"default-router": "always"})
	x.Commit()
	l.waitRA(t, 10*time.Second, "always, with no default", func(p raPacket) bool { return p.Lifetime == 600 })

	// The upstream router is back, and a route in wanb: lan0 at 600 by itself, lan2 now too, and
	// lan1 once an nptv6 row translates its ULA.
	up.start()
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd0, obj{"default-router": "auto"})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:ffff::1"}, "routing-table": tbl})
	x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "out-interface": "wan0", "inside-prefix": "fd00:db8:9::/48", "outside-prefix": "2001:db8:99::/48"})
	x.Commit()
	l.waitRA(t, 20*time.Second, "back at 600", func(p raPacket) bool { return p.Lifetime == 600 })
	waitRAOn(t, host2, "h2", 15*time.Second, "for lan2 with a default in wanb", func(p raPacket) bool { return p.Lifetime == 600 })
	waitRAOn(t, host1, "h1", 15*time.Second, "for the ULA LAN behind nptv6", func(p raPacket) bool { return p.Lifetime == 600 })

	// never, with the default there.
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd0, obj{"default-router": "never"})
	x.Commit()
	l.waitRA(t, 10*time.Second, "never, with a default", func(p raPacket) bool { return p.Lifetime == 0 && len(p.Prefixes) > 0 })
}

// Who RAs go to and how: clients, unrestricted-unicast, unicast-only, ra-solicited-unicast and
// ra-delay, on a switch with two hosts, each read from the host's own capture.
func TestRADelivery(t *testing.T) {
	b := newBox(t, "ra")
	if err := os.Chmod(b.dir, 0o711); err != nil {
		t.Fatal(err)
	}
	sw := newNS(t, "sw")
	sw.IP("link", "add", "br0", "type", "bridge")
	sw.IP("link", "set", "br0", "up")
	h1, h2 := newNS(t, "h1"), newNS(t, "h2")
	veth(t, b.NS, "lan0", sw, "p0")
	veth(t, h1, "e1", sw, "p1")
	veth(t, h2, "e2", sw, "p2")
	for _, p := range []string{"p0", "p1", "p2"} {
		sw.IP("link", "set", p, "master", "br0")
	}
	b.Start()
	ll1, ll2 := linkLocal(t, h1, "e1"), linkLocal(t, h2, "e2")
	x := b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	nd := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always", "dns": []string{"2001:db8:5:1::1"}, "clients": []string{ll1}})
	x.Commit()
	time.Sleep(time.Second)
	// clients: h1 gets RAs, to its own address, and h2 none, and h2's solicitation is refused.
	s1, s2 := captureRAs(t, h1, "e1"), captureRAs(t, h2, "e2")
	time.Sleep(9 * time.Second)
	got1, got2 := s1(), s2()
	if len(got1) < 2 {
		t.Fatalf("h1, a client, got %d RAs in 9 s", len(got1))
	}
	for _, p := range got1 {
		if p.Dst != ll1 {
			t.Errorf("an RA to h1 sent to %s, not its own %s", p.Dst, ll1)
		}
	}
	if len(got2) != 0 {
		t.Errorf("h2, not a client, got %d RAs", len(got2))
	}
	if solicit(h2, "e2") {
		t.Error("h2's solicitation was answered, though it isn't a client")
	}
	// unrestricted-unicast: h2's solicitation is answered now, by unicast to it.
	x = b.Begin()
	x.Set("/ipv6/nd", nd, obj{"unrestricted-unicast": true})
	x.Commit()
	time.Sleep(time.Second)
	s2 = captureRAs(t, h2, "e2")
	ok := solicit(h2, "e2")
	got2 = s2()
	if !ok || len(got2) == 0 || got2[len(got2)-1].Dst != ll2 {
		t.Errorf("with unrestricted-unicast, h2's solicitation: answered %v, %+v", ok, got2)
	}
	// unicast-only, no clients: nothing unsolicited, and a solicitation answered by unicast.
	x = b.Begin()
	x.Set("/ipv6/nd", nd, obj{"clients": nil, "unrestricted-unicast": false, "unicast-only": true})
	x.Commit()
	time.Sleep(2 * time.Second)
	s1 = captureRAs(t, h1, "e1")
	time.Sleep(9 * time.Second)
	if got := s1(); len(got) != 0 {
		t.Errorf("unicast-only sent %d unsolicited RAs: %+v", len(got), got[0])
	}
	s1 = captureRAs(t, h1, "e1")
	ok = solicit(h1, "e1")
	got1 = s1()
	if !ok || len(got1) == 0 || got1[len(got1)-1].Dst != ll1 {
		t.Errorf("unicast-only, h1's solicitation: answered %v, %+v", ok, got1)
	}
	// ra-solicited-unicast off and ra-delay 9. Measured on radvd 2.21, a solicitation within
	// ra-delay of the last multicast RA isn't answered at all, and one after it is answered at
	// once, by multicast. The reload's own RA is the last one. ra-delay 3 is the control.
	x = b.Begin()
	x.Set("/ipv6/nd", nd, obj{"unicast-only": false, "ra-solicited-unicast": false, "ra-interval": "30-40", "ra-lifetime": 120, "ra-delay": 9})
	x.Commit()
	reload := time.Now()
	// 5 s after: past radvd's own 3, so only ra-delay 9 keeps it unanswered.
	time.Sleep(5 * time.Second)
	s1 = captureRAs(t, h1, "e1")
	early := solicit(h1, "e1")
	time.Sleep(2 * time.Second)
	if got := s1(); early || len(got) != 0 {
		t.Errorf("with ra-delay 9, a solicitation 5 s after the last RA was answered: %v, %+v", early, got)
	}
	time.Sleep(time.Until(reload.Add(10 * time.Second)))
	s1 = captureRAs(t, h1, "e1")
	asked := time.Now()
	late := solicit(h1, "e1")
	got1 = s1()
	if !late || len(got1) == 0 || got1[0].Dst != "ff02::1" || got1[0].At.Sub(asked) > time.Second {
		t.Errorf("with ra-delay 9, a solicitation 10 s after the last RA, the answer: %v, %+v", late, got1)
	}
	x = b.Begin()
	x.Set("/ipv6/nd", nd, obj{"ra-delay": 3})
	x.Commit()
	time.Sleep(4 * time.Second)
	s1 = captureRAs(t, h1, "e1")
	asked = time.Now()
	ok = solicit(h1, "e1")
	got1 = s1()
	if !ok || len(got1) == 0 || got1[0].At.Sub(asked) > time.Second || got1[0].Dst != "ff02::1" {
		t.Errorf("with ra-delay 3, 4 s after the last RA, the answer: %v, %+v", ok, got1)
	}
}

// shutdownRA stops radvd, which the box starts again, and returns its last RA: the one with a
// router lifetime of 0, which radvd sends only with remove-adv-on-exit on, measured on 2.21.
func shutdownRA(t *testing.T, l *raLab) raPacket {
	t.Helper()
	pid := l.radvdPid(t)
	stop := captureRAs(t, l.host, "h0")
	syscall.Kill(pid, syscall.SIGTERM)
	eventually(t, 5*time.Second, "radvd started again", func() bool { n := l.radvdPid(t); return n != 0 && n != pid })
	time.Sleep(time.Second)
	for _, p := range stop() {
		if p.Lifetime == 0 {
			return p
		}
	}
	t.Fatal("no shutdown RA, with a router lifetime of 0")
	return raPacket{}
}

// What radvd sends as it stops: route-remove-on-exit, dns-flush-on-exit, dnssl-flush-on-exit and
// a prefix's deprecate-on-exit, each read from the shutdown RA, against the shutdown RA with them
// off. radvd sends one only with remove-adv-on-exit on (W-ND-8).
func TestRAShutdownKnobs(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:2::1/64", "interface": "lan0", "advertise": "no"})
	nd := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always", "ra-lifetime": 600, "remove-adv-on-exit": true,
		"dns": []string{"2001:db8:5:1::1"}, "dnssl": []string{"lan.example.net"}, "route": []string{"2001:db8:9::/48"}})
	p2 := x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:2::/64"})
	x.Commit()
	l.waitRA(t, 15*time.Second, "with both prefixes", func(p raPacket) bool { return len(p.Prefixes) == 2 })
	off := shutdownRA(t, l)
	if r, _ := optOf(off.Routes, "2001:db8:9::/48"); r.Lifetime == 0 {
		t.Errorf("route-remove-on-exit off, and the route went out at 0: %+v", off.Routes)
	}
	if d, _ := optOf(off.DNS, "2001:db8:5:1::1"); d.Lifetime == 0 {
		t.Errorf("dns-flush-on-exit off, and the DNS server went out at 0: %+v", off.DNS)
	}
	if d, _ := optOf(off.DNSSL, "lan.example.net"); d.Lifetime == 0 {
		t.Errorf("dnssl-flush-on-exit off, and the search list went out at 0: %+v", off.DNSSL)
	}
	if p, _ := off.prefix("2001:db8:5:2::/64"); p.Preferred == 0 {
		t.Errorf("deprecate-on-exit off, and the prefix went out deprecated: %+v", p)
	}
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd, obj{"dns-flush-on-exit": true, "dnssl-flush-on-exit": true, "route-remove-on-exit": true})
	x.Set("/ipv6/nd/prefix", p2, obj{"deprecate-on-exit": true})
	x.Commit()
	l.waitRA(t, 15*time.Second, "after the change", func(p raPacket) bool { return p.Lifetime == 600 })
	on := shutdownRA(t, l)
	if r, ok := optOf(on.Routes, "2001:db8:9::/48"); !ok || r.Lifetime != 0 {
		t.Errorf("route-remove-on-exit: %+v", on.Routes)
	}
	if d, ok := optOf(on.DNS, "2001:db8:5:1::1"); !ok || d.Lifetime != 0 {
		t.Errorf("dns-flush-on-exit: %+v", on.DNS)
	}
	if d, ok := optOf(on.DNSSL, "lan.example.net"); !ok || d.Lifetime != 0 {
		t.Errorf("dnssl-flush-on-exit: %+v", on.DNSSL)
	}
	if p, ok := on.prefix("2001:db8:5:2::/64"); !ok || p.Preferred != 0 || p.Valid < 7200 {
		t.Errorf("deprecate-on-exit: %+v", p)
	}
	if p, ok := on.prefix("2001:db8:5:1::/64"); !ok || p.Preferred == 0 {
		t.Errorf("the prefix without deprecate-on-exit, the control: %+v", p)
	}
}

// router-address, dhcp6-pd-preferred, advertise-interval and ra-src-address from the wire, each
// against the same RA without it, and send-now and remove-now.
func TestRAPrefixFlagsAndActions(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:2::1/64", "interface": "lan0", "advertise": "no"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:3::1/64", "interface": "lan0", "advertise": "no"})
	x.Add("/ipv6/address", obj{"address": "fe80::99/64", "interface": "lan0"})
	nd := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always", "dns": []string{"2001:db8:5:1::1"}})
	x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "router-address": true})
	x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:2::/64", "dhcp6-pd-preferred": true})
	p3 := x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:3::/64", "deprecate-for": "1h"})
	x.Commit()
	before := l.waitRA(t, 15*time.Second, "with three prefixes", func(p raPacket) bool { return len(p.Prefixes) == 3 })
	if before.Interval != 0 {
		t.Errorf("before: an interval option of %d", before.Interval)
	}

	if p, _ := before.prefix("2001:db8:5:1::/64"); !p.Router || p.Written != "2001:db8:5:1::1/64" {
		t.Errorf("router-address: %+v", p)
	}
	if p, _ := before.prefix("2001:db8:5:2::/64"); !p.PD || p.Router {
		t.Errorf("dhcp6-pd-preferred: %+v", p)
	}
	if p, _ := before.prefix("2001:db8:5:3::/64"); p.PD || p.Router || p.Written != "2001:db8:5:3::/64" {
		t.Errorf("the prefix with neither, the control: %+v", p)
	}
	x = l.b.Begin()
	// The box's other link-local: ra-src-address picks it over fe80::99, and then fe80::99 over it.
	own := ""
	for _, a := range l.b.NS.Addrs("lan0") {
		if strings.HasPrefix(a, "fe80::") && !strings.HasPrefix(a, "fe80::99/") {
			own = strings.Split(a, "/")[0]
		}
	}
	x.Set("/ipv6/nd", nd, obj{"ra-src-address": []string{own}})
	x.Commit()
	l.waitRA(t, 15*time.Second, "from "+own, func(p raPacket) bool { return p.Src == own })
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd, obj{"advertise-interval": true, "ra-src-address": []string{"fe80::99"}})
	x.Commit()
	after := l.waitRA(t, 15*time.Second, "from fe80::99", func(p raPacket) bool { return p.Src == "fe80::99" })
	if after.Interval != 4000 {
		t.Errorf("advertise-interval: %d ms, want 4000", after.Interval)
	}
	// send-now, against a quiet window first.
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd, obj{"ra-interval": "30-40"})
	x.Commit()
	time.Sleep(4 * time.Second)
	stop := captureRAs(t, l.host, "h0")
	time.Sleep(2 * time.Second)
	if got := stop(); len(got) != 0 {
		t.Fatalf("the quiet window had %d RAs, so send-now can't be told apart", len(got))
	}
	stop = captureRAs(t, l.host, "h0")
	asked := time.Now()
	l.b.Action("/rest/ipv6/nd/action/send-now", obj{})
	time.Sleep(time.Second)
	if got := stop(); len(got) == 0 || got[0].At.Sub(asked) > time.Second {
		t.Errorf("send-now: %+v", got)
	}
	// remove-now cuts a deprecation short: valid and preferred at 0, then gone.
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd, obj{"ra-interval": "3-4"})
	x.Set("/ipv6/nd/prefix", p3, obj{"disabled": true})
	x.Commit()
	l.waitRA(t, 15*time.Second, "with 5:3 deprecated", func(p raPacket) bool {
		x, ok := p.prefix("2001:db8:5:3::/64")
		return ok && x.Preferred == 0 && x.Valid == 7200
	})
	stop = captureRAs(t, l.host, "h0")
	l.b.Action("/rest/ipv6/nd/prefix/"+p3+"/action/remove-now", obj{})
	time.Sleep(2 * time.Second)
	zero := false
	for _, p := range stop() {
		if x, ok := p.prefix("2001:db8:5:3::/64"); ok && x.Valid == 0 && x.Preferred == 0 {
			zero = true
		}
	}
	if !zero {
		t.Error("remove-now sent no RA with 5:3 at 0/0")
	}
	l.waitRA(t, 50*time.Second, "without 5:3", func(p raPacket) bool {
		_, ok := p.prefix("2001:db8:5:3::/64")
		return !ok && len(p.Prefixes) > 0
	})
}
