//go:build linux

package nettest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The BIRD and FRR fixes, against a real BIRD (3.2.4 on the lab VMs) and FRR: interface patterns are first
// match, a local address given as an interface is written, a crash with one session that was
// never up keeps the routes, a neighbour's own prefix limit is not this box's and a shutdown
// message reaches the neighbour as typed. Each test has a control that shows the observation can see
// the thing it says is absent.

func p4Birdc(b *Box, cmd string) string {
	return bfdBirdc(b.NS, filepath.Join(b.dir, "bird-run", "bird.ctl"), cmd)
}

// p4MAC is an interface's hardware address.
func p4MAC(n *NS, dev string) string {
	f := strings.Fields(n.IP("-o", "link", "show", dev))
	for i, w := range f {
		if w == "link/ether" && i+1 < len(f) {
			return f[i+1]
		}
	}
	return "00:00:00:00:00:00"
}

// p4OSPFLab is a box with lan0 and lan1, each cabled to a namespace that runs FRR's OSPF on both families.
func p4OSPFLab(t *testing.T) (*Box, *NS) {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "198.51.100.129/25", "dev", "n0")
	nb.IP("-6", "addr", "add", "2001:db8:41::2/64", "dev", "n0", "nodad")
	nb.IP("addr", "add", "192.0.2.82/28", "dev", "n1")
	nb.IP("-6", "addr", "add", "2001:db8:42::2/64", "dev", "n1", "nodad")
	nb.IP("-6", "addr", "add", "fe80::2/64", "dev", "n1", "nodad")
	startFRR(t, nb, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n network 198.51.100.128/25 area 0\n network 192.0.2.80/28 area 0\n",
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\ninterface n1\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n",
	})
	return b, nb
}

func p4OSPFAddresses(x *Tx) {
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.130/25", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.81/28", "interface": "lan1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:42::1/64", "interface": "lan1"})
}

// TestP4Fix03OSPFExclusionIsFirstMatch: interfaces lan*,-lan1 runs OSPF on lan0 and nothing on lan1, on OSPFv2 and
// OSPFv3. BIRD takes the first pattern that matches, so with the exclusion written after the wildcard (the old
// output) lan1 runs OSPF and the neighbour on it forms an adjacency. The controls: lan0 forms adjacencies on both
// versions, and the capture sees the box's hellos on lan0.
func TestP4Fix03OSPFExclusionIsFirstMatch(t *testing.T) {
	b, nb := p4OSPFLab(t)
	b.Start()
	// The box's own OSPF packets on each cable, by the box's end's hardware address, whatever the family.
	excl := pcapCount(t, nb, "n1", "ether src "+p4MAC(b.NS, "lan1")+" and (ip proto 89 or ip6 proto 89)")
	incl := pcapCount(t, nb, "n0", "ether src "+p4MAC(b.NS, "lan0")+" and (ip proto 89 or ip6 proto 89)")
	// Every OSPF packet the box puts on lan1, with its time, kept for the failure message.
	dbg := exec.Command("ip", "netns", "exec", nb.Name, "tcpdump", "-n", "-e", "-tt", "-v", "-l", "-i", "n1", "ether src "+p4MAC(b.NS, "lan1")+" and (ip proto 89 or ip6 proto 89)")
	var dbgOut bytes.Buffer
	dbg.Stdout = &dbgOut
	if err := dbg.Start(); err != nil {
		t.Fatal(err)
	}
	stamp := func(what string) string { return fmt.Sprintf("%.3f %s\n", float64(time.Now().UnixMilli())/1000, what) }
	events := stamp("capture running")
	defer func() {
		dbg.Process.Signal(syscall.SIGINT)
		dbg.Wait()
		{
			t.Logf("events:\n%spackets from lan1:\n%s", events, dbgOut.String())
		}
	}()
	x := b.Begin()
	p4OSPFAddresses(x)
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan*", "-lan1"}})
	}
	events += stamp("commit sent")
	x.Commit()
	events += stamp("commit returned")
	eventually(t, 90*time.Second, "OSPF neighbours full on lan0 for v2 and v3", func() bool {
		full := 0
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				full++
			}
		}
		return full >= 2
	})
	events += stamp("neighbours full")
	time.Sleep(25 * time.Second)
	ifs := p4Birdc(b, "show ospf interface")
	events += stamp("show ospf interface read")
	t.Logf("BIRD's OSPF interfaces:\n%s", ifs)
	if !strings.Contains(ifs, "lan0") {
		t.Errorf("control: BIRD has no OSPF interface lan0:\n%s", ifs)
	}
	if strings.Contains(ifs, "lan1") {
		t.Errorf("OSPF runs on the excluded lan1:\n%s", ifs)
	}
	if n := incl(); n == 0 {
		t.Error("control: the capture on lan0 saw no hello from the box")
	}
	if n := excl(); n != 0 {
		t.Errorf("the box sent %d OSPF packets on the excluded lan1", n)
	}
}

// TestP4Fix03OSPFNetworksBindToEveryPattern: with interfaces lan0,lan1 and networks 192.0.2.64/28, OSPF runs on
// lan0 only for that prefix. In BIRD a prefix binds to the pattern before it, so the old output (lan0 first, the
// prefix after lan1) ran lan0 on every address and sent hellos from 198.51.100.130 as well. IPv4 only: BIRD
// takes a prefix after an interface pattern on OSPFv2 alone.
func TestP4Fix03OSPFNetworksBindToEveryPattern(t *testing.T) {
	b, nb := p4OSPFLab(t)
	b.Start()
	other := pcapCount(t, nb, "n0", "ip proto 89 and src host 198.51.100.130")
	named := pcapCount(t, nb, "n0", "ip proto 89 and src host 192.0.2.66")
	x := b.Begin()
	p4OSPFAddresses(x)
	inst := x.Add("/routing/ospf/instance", obj{"name": "site2", "version": "2", "router-id": "192.0.2.66"})
	area := x.Add("/routing/ospf/area", obj{"name": "bb2", "instance": inst, "area-id": "0"})
	x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0", "lan1"}, "networks": []string{"192.0.2.64/28"}})
	x.Commit()
	eventually(t, 90*time.Second, "an OSPF neighbour full on 192.0.2.64/28", func() bool {
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				return true
			}
		}
		return false
	})
	time.Sleep(25 * time.Second)
	t.Logf("BIRD's OSPF interfaces:\n%s", p4Birdc(b, "show ospf interface"))
	if named() == 0 {
		t.Error("control: no hello from the named network's address")
	}
	if n := other(); n != 0 {
		t.Errorf("the box sent %d OSPF packets from 198.51.100.130, which networks leaves out", n)
	}
}

// p4BGPLab is the BGP lab with the neighbour's second pair of neighbours shut down. They connect in to the box's
// second addresses, which BIRD takes as the peer's own session, and a session that goes down on one of these tests is
// left half-open (BIRD Established, FRR Active; A-2511). These tests read the first pair only.
func p4BGPLab(t *testing.T) *bgpEnv {
	e := newBGPLab(t)
	for _, a := range []string{bgpBox4b, bgpBox6b} {
		e.fa.vtyshAll("configure terminal", "router bgp 64500", "neighbor "+a+" shutdown")
	}
	if !e.up(t, 90*time.Second) {
		t.Fatalf("sessions\n%s", e.diag())
	}
	return e
}

// p4WanLab is a box with wan0 cabled to isp, the neighbour's far addresses on isp0, and a dummy lan0 that
// holds the addresses a local-address names (not on the cable's subnet, so the source can only come from the row).
func p4WanLab(t *testing.T) (*Box, *NS) {
	requireBIRD(t)
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	b.NS.IP("link", "add", "lan0", "type", "dummy")
	b.NS.IP("link", "set", "lan0", "up")
	isp.IP("addr", "add", bgpFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", bgpFar6+"/64", "dev", "isp0", "nodad")
	return b, isp
}

// TestP4Fix03LocalAddressAsInterface: a BGP peer's local-address and a BFD neighbour's neighbor-local-address given as
// an interface are the interface's address on the wire, on both families. The old output left the setting out and
// BIRD used the route's source. The controls: a peer with no local-address uses wan0's address on the same capture.
func TestP4Fix03LocalAddressAsInterface(t *testing.T) {
	b, isp := p4WanLab(t)
	b.Start()
	// What the isp sees: BGP connects and BFD multihop packets, by source.
	bgp4 := pcapCount(t, isp, "isp0", "tcp dst port 179 and src host 192.0.2.99")
	bgp6 := pcapCount(t, isp, "isp0", "tcp dst port 179 and src host 2001:db8:99::99")
	ctl4 := pcapCount(t, isp, "isp0", "tcp dst port 179 and src host "+bgpBox4)
	bfd4 := pcapCount(t, isp, "isp0", "udp dst port 4784 and src host 192.0.2.99")
	bfd6 := pcapCount(t, isp, "isp0", "udp dst port 4784 and src host 2001:db8:99::99")
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bgpBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bgpBox6 + "/64", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.99/32", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:99::99/128", "interface": "lan0"})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	tmpl := x.Add("/routing/bgp/template", obj{"name": "base", "instance": inst, "in-filter": "all"})
	x.Add("/routing/bgp/peer", obj{"name": "via4", "template": tmpl, "remote-address": bgpFar4, "remote-as": 64500, "local-address": "lan0"})
	x.Add("/routing/bgp/peer", obj{"name": "via6", "template": tmpl, "remote-address": bgpFar6, "remote-as": 64500, "local-address": "lan0"})
	x.Add("/routing/bfd", obj{"name": "mh", "scope": "multihop"})
	x.Add("/routing/bfd", obj{"name": "n4", "scope": "neighbor", "neighbor-address": "198.51.100.77", "neighbor-multihop": true, "neighbor-local-address": "lan0"})
	x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": "2001:db8:77::77", "neighbor-multihop": true, "neighbor-local-address": "lan0"})
	x.Commit()
	// A second peer without local-address, which connects from the cable's own address: the capture's control.
	x = b.Begin()
	x.Add("/routing/bgp/peer", obj{"name": "plain", "template": tmpl, "remote-address": "203.0.113.5", "remote-as": 64500})
	x.Commit()
	isp.IP("addr", "add", "203.0.113.5/29", "dev", "isp0")
	b.NS.IP("route", "add", "198.51.100.77/32", "via", bgpFar4)
	b.NS.IP("-6", "route", "add", "2001:db8:77::77/128", "via", bgpFar6)
	time.Sleep(40 * time.Second)
	for _, c := range []struct {
		what string
		n    func() int
	}{{"BGP IPv4 from lan0's address", bgp4}, {"BGP IPv6 from lan0's address", bgp6}, {"BFD IPv4 from lan0's address", bfd4}, {"BFD IPv6 from lan0's address", bfd6}} {
		if got := c.n(); got == 0 {
			t.Errorf("%s: nothing on the wire\nBIRD's config for it:\n%s", c.what, p4Birdc(b, "show protocols all"))
		}
	}
	if ctl4() == 0 {
		t.Error("control: a peer with no local-address sent nothing from wan0's address")
	}
}

// TestP4Fix03CrashWithASessionNeverUp: BIRD is killed with two sessions Established and a third peer that was never
// up. After graceful-restart-wait the two sessions' routes are still in the kernel (the third peer's absence says
// nothing about them), on both families, and no bird-routes-removed alarm is raised. The control: the routes were
// there before the kill.
func TestP4Fix03CrashWithASessionNeverUp(t *testing.T) {
	e := p4BGPLab(t)
	x := e.b.Begin()
	x.Set("/routing/bird", "", obj{"graceful-restart-wait": 25})
	x.Commit()
	if !e.up(t, 120*time.Second) {
		t.Fatalf("the sessions did not come back after the wait was set\n%s", e.diag())
	}
	x = e.b.Begin()
	x.Add("/routing/bgp/peer", obj{"name": "spare", "template": e.tmpl, "remote-address": "203.0.113.6", "remote-as": 64501})
	x.Commit()
	routes := func() string { return birdRoutes(e.b.NS) }
	if !poll(60*time.Second, func() bool {
		r := routes()
		return strings.Contains(r, "192.0.2.0/24") && strings.Contains(r, "2001:db8:300::/48")
	}) {
		t.Fatalf("control: BIRD's routes are not in the kernel before the kill:\n%s", routes())
	}
	// BIRD's own pid file, and its command line checked before the kill.
	pidFile := filepath.Join(e.b.dir, "bird-run", "bird.pid")
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid := strings.TrimSpace(string(raw))
	if cmdline, _ := os.ReadFile("/proc/" + pid + "/cmdline"); !strings.Contains(string(cmdline), "bird") {
		t.Fatalf("pid %s is not BIRD: %q", pid, cmdline)
	}
	e.b.NS.Run("kill", "-9", pid)
	time.Sleep(60 * time.Second) // past graceful-restart-wait (25 s), the supervisor's ticks and the sessions' return
	if !e.up(t, 60*time.Second) {
		t.Fatalf("the sessions did not come back after the crash\n%s", e.diag())
	}
	if r := routes(); !strings.Contains(r, "192.0.2.0/24") || !strings.Contains(r, "2001:db8:300::/48") {
		t.Errorf("the routes of the Established sessions were removed after the crash:\n%s", r)
	}
	for _, k := range e.b.alarms() {
		if strings.HasPrefix(k, "bird-routes-removed") {
			t.Errorf("bird-routes-removed raised though both sessions came back: %s", k)
		}
	}
}

// TestP4Fix03NeighbourPrefixLimit: the neighbour (FRR) closes the session with a Cease "Maximum number of prefixes
// reached" because this box announced more than its limit. The box's session row shows it as the last notification
// received (class Received:), and the box raises no bgp-limit-hit alarm for a limit it doesn't have. The controls:
// before the neighbour has a limit no row holds that notification; this box's own receive-limit raises the alarm
// (TestP4Fix03OwnPrefixLimitIsStillOurs).
//
// FRR sends the Cease as soon as the limit is configured over a session that already holds two prefixes, and stays
// idle on it (no restart is configured), refusing BIRD's next attempts. BIRD keeps one last error per session: it
// connects again once connect-delay has passed, and the refusal's socket error replaces the Cease. So the Cease is on
// show for connect-delay (set to 30 s here), not always at once for the two families, and each family is caught on
// its own from the box's row, read every quarter second. The old form of this test also ran "clear bgp *" after the limit,
// which clears FRR's overflow and starts a new session that FRR sometimes leaves Established with both prefixes
// accepted (the box then has nothing to show), and it read BIRD with a three-second socket read per family and wanted
// both families to show the Cease in one pass (A-3585).
func TestP4Fix03NeighbourPrefixLimit(t *testing.T) {
	e := p4BGPLab(t)
	// The box announces two prefixes per family: FRR's limit is one. connect-delay holds BIRD back from its next
	// attempt for 30 s after the Cease, so the Cease stays BIRD's last error that long: the default 5 s was too short
	// for the alarm check below once in ten runs.
	x := e.b.Begin()
	x.Set("/routing/bgp/peer", e.peers["ipv4"], obj{"network": []string{bgpNet4, "198.18.1.0/24"}, "connect-delay": 30})
	x.Set("/routing/bgp/peer", e.peers["ipv6"], obj{"network": []string{bgpNet6, "2001:db8:ff01::/48"}, "connect-delay": 30})
	x.Commit()
	if !e.up(t, 90*time.Second) {
		t.Fatalf("sessions\n%s", e.diag())
	}
	const cease = "Maximum number of prefixes reached"
	rows := func() map[string]obj {
		out := map[string]obj{}
		for _, r := range e.b.Rows("/rest/routing/bgp/session") {
			out[fmt.Sprint(r["name"])] = r
		}
		return out
	}
	name := func(f family) string { return f.pick("a4", "a6") }
	// The control: with no limit on the neighbour, no row holds its limit's notification, so what is caught below
	// was not there before.
	before := rows()
	for _, f := range both {
		r, ok := before[name(f)]
		if !ok {
			t.Fatalf("%s: the box has no session row for %s: %v", f.name, name(f), before)
		}
		if strings.Contains(fmt.Sprint(r["last-notification-received"]), cease) || strings.Contains(fmt.Sprint(r["last-error"]), cease) {
			t.Fatalf("%s: the row holds the neighbour's limit before it has one: %v", f.name, r)
		}
	}
	noAlarm := func(when string) {
		for _, k := range e.b.alarms() {
			if strings.HasPrefix(k, "bgp-limit-hit") {
				t.Errorf("%s: a neighbour's prefix limit raised bgp-limit-hit on this box: %s", when, k)
			}
		}
	}
	e.fa.vtyshAll("configure terminal", "log stdout debugging", "debug bgp neighbor-events")
	e.fa.vtyshAll("configure terminal", "router bgp 64500", "address-family ipv4 unicast", "neighbor "+bgpBox4+" maximum-prefix 1", "exit-address-family",
		"address-family ipv6 unicast", "neighbor "+bgpBox6+" maximum-prefix 1", "exit-address-family")
	caught := map[string]obj{}
	var last time.Time
	t0 := time.Now()
	poll(90*time.Second, func() bool {
		now := rows()
		for _, f := range both {
			if caught[f.name] != nil {
				continue
			}
			if r := now[name(f)]; strings.Contains(fmt.Sprint(r["last-notification-received"]), cease) {
				caught[f.name], last = r, time.Now()
				t.Logf("%s at %.1fs: last-error %q, class %q, last-notification-received %q", f.name, time.Since(t0).Seconds(), r["last-error"], r["last-error-class"], r["last-notification-received"])
			}
		}
		return len(caught) == len(both)
	})
	for _, f := range both {
		r := caught[f.name]
		if r == nil {
			raw, _ := os.ReadFile(filepath.Join(e.fa.dir, "bgpd.log"))
			t.Fatalf("%s: the box's session row never showed the neighbour's Cease (%s)\nBIRD:\n%s\nFRR:\n%s\nFRR's log:\n%s", f.name, e.diag(),
				strings.Join(e.block(f), "\n"), e.fa.vtysh("show bgp neighbors "+f.pick(bgpBox4, bgpBox6)), raw)
		}
		// The reading: BIRD writes the neighbour's notification with the Received: class.
		if r["last-error-class"] != "Received:" || !strings.HasPrefix(fmt.Sprint(r["last-error"]), "Received:") {
			t.Errorf("%s: the neighbour's limit is not of the Received: class, so the reading is stale: %v", f.name, r)
		}
	}
	// The alarm, inside the window. The box reads BIRD for its limits once a second, and the alarms follow the next
	// reconcile pass, which can be long after BIRD has replaced the Cease. So: two of the box's readings, then a commit
	// that does not touch BIRD (a new host name), which brings the alarms up to date at once, then the alarms. The check
	// counts only if the rows still show the Cease after it; the break check that drops the Received: exemption failed
	// here (A-3585).
	time.Sleep(time.Until(last.Add(2 * time.Second)))
	x = e.b.Begin()
	x.Set("/system/identity", "", obj{"name": "p4-limit"})
	if rep := x.Commit(); rep.Touches("bird") {
		t.Errorf("the host name's commit touched BIRD: %s", rep)
	}
	noAlarm("in the Cease's window")
	after := rows()
	for _, f := range both {
		if !strings.Contains(fmt.Sprint(after[name(f)]["last-notification-received"]), cease) {
			t.Errorf("%s: BIRD had replaced the Cease before the alarm check, so the check shows nothing: %v", f.name, after[name(f)])
		}
	}
	time.Sleep(10 * time.Second)
	noAlarm("after the Cease")
	// The neighbour still holds its limit: a session that came back would have made the checks above about something else.
	for _, f := range both {
		if st := jpath(e.frrNeighbour(f), "bgpState"); st == "Established" {
			t.Errorf("%s: FRR took the session back up over its limit: %s", f.name, e.diag())
		}
	}
}

// TestP4Fix03OwnPrefixLimitIsStillOurs is the control for the test above: a receive-limit of 1 on this box, past which
// FRR's routes are refused, raises bgp-limit-hit on both families.
func TestP4Fix03OwnPrefixLimitIsStillOurs(t *testing.T) {
	e := newBGPLab(t)
	x := e.b.Begin()
	x.Set("/routing/bgp/peer", e.peers["ipv4"], obj{"receive-limit": 1})
	x.Set("/routing/bgp/peer", e.peers["ipv6"], obj{"receive-limit-ipv6": 1})
	x.Commit()
	if !poll(90*time.Second, func() bool {
		for _, k := range e.b.alarms() {
			if strings.HasPrefix(k, "bgp-limit-hit") {
				return true
			}
		}
		return false
	}) {
		t.Errorf("this box's own receive-limit raised no bgp-limit-hit\n%s\n%s", e.birdc("show protocols all"), e.diag())
	}
}

// TestP4Fix03ShutdownMessage: a message with a quote is refused before BIRD sees it, and a backslash reaches the
// neighbour once, as typed. The controls: a plain message arrives, on both families (read from FRR's account of why
// the session went down).
func TestP4Fix03ShutdownMessage(t *testing.T) {
	e := p4BGPLab(t)
	// FRR's bgpd writes the Cease's shutdown communication to its log; its neighbour display leaves the text out.
	e.fa.vtyshAll("configure terminal", "log stdout debugging", "debug bgp neighbor-events")
	for _, f := range both {
		path := "/rest/routing/bgp/peer/" + e.peers[f.name] + "/action/"
		if code, out := e.b.runAction(path+"disable", obj{"message": `say "no"`}); code == 200 {
			t.Errorf("%s: a message with a quote was accepted: %v", f.name, out)
		}
		if got := label(e.block(f), "BGP state"); got != "Established" {
			t.Errorf("%s: the refused message disturbed the session: %s", f.name, got)
		}
		for _, msg := range []string{"maintenance window", `back\slash`} {
			if code, out := e.b.runAction(path+"disable", obj{"message": msg}); code != 200 {
				t.Fatalf("%s: disable with %q: %d %v", f.name, msg, code, out)
			}
			var seen string
			poll(30*time.Second, func() bool {
				raw, _ := os.ReadFile(filepath.Join(e.fa.dir, "bgpd.log"))
				seen = string(raw)
				return strings.Contains(seen, msg)
			})
			if !strings.Contains(seen, msg) {
				t.Errorf("%s: FRR's log has no %q:\n%s", f.name, msg, seen)
			}
			if strings.Contains(msg, `\`) && strings.Contains(seen, `back\\slash`) {
				t.Errorf("%s: the backslash reached the neighbour doubled:\n%s", f.name, seen)
			}
			if code, out := e.b.runAction(path+"enable", obj{}); code != 200 {
				t.Fatalf("%s: enable: %d %v", f.name, code, out)
			}
			if !e.up(t, 90*time.Second) {
				t.Fatalf("%s: the session did not come back\n%s", f.name, e.diag())
			}
		}
	}
}
