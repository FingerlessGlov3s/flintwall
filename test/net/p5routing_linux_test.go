//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// the findings that need a lab with a real BIRD and, for the OSPF
// ones, a real firewall and a neighbour.

func bpidOf(e *ospfEnv) string {
	raw, _ := os.ReadFile(filepath.Join(e.b.dir, "bird-run", "bird.pid"))
	return strings.TrimSpace(string(raw))
}

func nftOf(e *ospfEnv) string {
	out, _ := e.b.NS.Try("nft", "list", "table", "inet", "flintwall")
	return out
}

// segfaultsOf counts the segmentation faults of one BIRD process in the kernel log, which names it bird[<pid>].
func segfaultsOf(pid string) int {
	if pid == "" {
		return 0
	}
	out, _ := exec.Command("sh", "-c", `dmesg | grep -cF 'bird[`+pid+`]: segfault'`).Output()
	var n int
	fmt.Sscan(strings.TrimSpace(string(out)), &n)
	return n
}

// segfaults counts BIRD's crashes in the kernel log.
func segfaults() int {
	out, _ := exec.Command("sh", "-c", "dmesg | grep -c 'bird.*segfault'").Output()
	var n int
	fmt.Sscan(strings.TrimSpace(string(out)), &n)
	return n
}

// birdAborts is the kernel log's lines for a BIRD process (any of its threads) ended by a signal, an abort (signal 6)
// among them, which the kernel writes only with kernel.print-fatal-signals on. On the lab's 6.18 the line is
// "bird: bird: potentially unexpected fatal signal 6." (read from a 3.2.4 abort, A-3087), with no pid in it. Signal 11
// is left out: a segmentation fault has its own line with the pid, which segfaults and segfaultsOf count, and a planned
// stop of 3.2.4 with BFD sessions ends in one (A-2761).
func birdAborts() []string {
	out, _ := exec.Command("sh", "-c", `dmesg | grep -E 'bird[^ ]*: (.* )?potentially unexpected fatal signal' | grep -v 'fatal signal 11\.'`).Output()
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(out)), " ", "_"))
}

// fatalSignalsOn turns kernel.print-fatal-signals on, so an abort is in the kernel log, and reads it back.
func fatalSignalsOn(t *testing.T) {
	needRoot(t, "it writes kernel.print-fatal-signals")
	t.Helper()
	exec.Command("sysctl", "-w", "kernel.print-fatal-signals=1").Run()
	if raw, _ := os.ReadFile("/proc/sys/kernel/print-fatal-signals"); strings.TrimSpace(string(raw)) != "1" {
		t.Fatalf("kernel.print-fatal-signals is %q: an abort would not be in the kernel log", strings.TrimSpace(string(raw)))
	}
}

// birdInPlaceOK is the test's own list of the BIRD versions shown to restart an OSPF instance with BFD sessions itself
// without ending (A-3087): on these, a router id or area change is a configure; on any other the daemon is restarted.
var birdInPlaceOK = map[string]bool{"3.4.0": true}

// ospfV2Since is when BIRD's OSPFv2 protocol last changed state, from show protocols ("name OSPF table state date time
// info"): a restart of the instance inside BIRD changes it. BIRD lists OSPFv2's first, as section does.
func ospfV2Since(e *ospfEnv) string {
	for _, l := range strings.Split(e.birdc("show protocols"), "\n") {
		if f := strings.Fields(l); len(f) >= 6 && f[1] == "OSPF" {
			return f[4] + " " + f[5]
		}
	}
	return ""
}

// birdVersionOf is the box's running BIRD's version, from show status.
func birdVersionOf(e *ospfEnv) string {
	for _, f := range strings.Fields(e.birdc("show status")) {
		if strings.Count(f, ".") == 2 && f[0] >= '0' && f[0] <= '9' {
			return f
		}
	}
	return ""
}

// TestP5OSPFWithTheFirewallOn runs OSPF and BFD behind the real firewall, which the other routing tests don't
// The neighbour asks for BFD on OSPFv2 and OSPFv3. Before use-bfd there is no BFD session (the
// control: nothing in the firewall carries it); after it the box's rows let the neighbour's packets in and the
// sessions come up on IPv4 (the neighbour's list) and on the IPv6 link-local one (BIRD's own list). The interface
// patterns that nft reads differently from BIRD (`*`, `lan?`) are then committed and the adjacencies have to stay
// Full for longer than the dead interval, with the rows read back from nft.
func TestP5OSPFWithTheFirewallOn(t *testing.T) {
	ospfFirewallOn = true
	defer func() { ospfFirewallOn = false }()
	e := newOSPFLabWith(t, map[string]string{"bfdd": "bfd\n", "ospfd+": "interface n0\n ip ospf bfd\n", "ospf6d+": "interface n0\n ipv6 ospf6 bfd\n"})
	if !e.up(t, 150*time.Second) {
		t.Fatalf("no adjacency with the firewall on, to start with:\n%s", nftOf(e))
	}
	if !strings.Contains(nftOf(e), "l4proto ospf") {
		t.Fatalf("control: the firewall has no OSPF row:\n%s", nftOf(e))
	}
	bx := e.b.Begin()
	bx.Add("/routing/bfd", obj{"name": "o", "scope": "interface", "interfaces": []string{"lan0"}})
	bx.Commit()
	time.Sleep(8 * time.Second)
	sessions := func() string { return e.birdc("show bfd sessions") }
	if strings.Contains(nftOf(e), "udp dport 3784") {
		t.Fatalf("control: a BFD row with no use-bfd:\n%s", nftOf(e))
	}
	if got := frrBFDOfBox(e, "2"); got == "up" {
		t.Fatalf("control: the neighbour's BFD session is up before use-bfd: %s", got)
	}
	set := func(on any) *Report {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/interface", e.ifc[v], obj{"use-bfd": on})
		}
		return x.commitAcked()
	}
	if r := set(true); r.Status != "applied" {
		t.Fatalf("use-bfd on: %s\n%s", r.Status, r.raw)
	}
	nft := nftOf(e)
	for _, want := range []string{"udp dport 3784 ip ttl 255", "udp dport 3784 ip6 hoplimit 255"} {
		if !strings.Contains(nft, want) {
			t.Errorf("no %q in the firewall:\n%s", want, nft)
		}
	}
	if !poll(60*time.Second, func() bool { return frrBFDOfBox(e, "2") == "up" }) {
		t.Errorf("the neighbour's BFD session with the box (IPv4) is %q behind the firewall\n%s", frrBFDOfBox(e, "2"), sessions())
	}
	if !poll(60*time.Second, func() bool { return strings.Count(sessions(), "Up") >= 2 }) {
		t.Errorf("BIRD has %d BFD sessions up behind the firewall, want one for each OSPF version (IPv4, IPv6 link-local)\n%s", strings.Count(sessions(), "Up"), sessions())
	}
	// Patterns: each is committed on the lan0 rows and the adjacencies must outlast the dead interval (40 s).
	for _, pat := range []string{"*", "lan?", "l*0", "lan*"} {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/interface", e.ifc[v], obj{"interfaces": []string{pat}})
		}
		r := x.commitAcked()
		if r.Status != "applied" {
			t.Errorf("interfaces %q: %s\n%s", pat, r.Status, r.raw)
			continue
		}
		time.Sleep(55 * time.Second)
		if !e.up(t, 60*time.Second) {
			t.Errorf("interfaces %q: the adjacency did not hold behind the firewall\n%s", pat, nftOf(e))
		}
		for _, l := range strings.Split(nftOf(e), "\n") {
			if strings.Contains(l, "l4proto ospf") && (strings.Contains(l, `"lan?"`) || strings.Contains(l, `"l*0"`) || strings.Contains(l, `iifname "*"`)) {
				t.Errorf("interfaces %q: nft was given a pattern it reads differently: %s", pat, l)
			}
		}
	}
}

// TestP5OSPFInstanceStopsWithBFD takes an OSPF instance that holds live BFD sessions through the ways of stopping or
// restarting it that the use-bfd fix did not cover: the instance disabled, its router id changed, a second
// area added, and the restart action. For each the commit or the action must work and BIRD must not crash (no
// segmentation fault in the kernel log), and the adjacency must come back. The neighbour asks for BFD on both versions.
// The router id and the second area are changes BIRD restarts the instance for inside the configure, which ended BIRD
// 3.2.4 with BFD sessions in it about half the time and reverted the commit: on such a version the plan has to restart
// the daemon for them, read from the commit's own answer (A-3087). On a version shown not to end there (3.4.0, A-3087)
// they are a configure, and BIRD must be the same process afterwards. Every case counts BIRD's aborts in the kernel log
// (print-fatal-signals) as crashes too. The restart action and the disable are never a daemon restart, so BIRD's pid must
// not change across them (OSPF-BFD-ACTION-1); on a version not on the list an abort of the action is logged, as known.
func TestP5OSPFInstanceStopsWithBFD(t *testing.T) {
	fatalSignalsOn(t)
	e := newOSPFLabWith(t, map[string]string{"bfdd": "bfd\n", "ospfd+": "interface n0\n ip ospf bfd\n", "ospf6d+": "interface n0\n ipv6 ospf6 bfd\n"})
	if !e.up(t, 150*time.Second) {
		t.Fatal("no adjacency to start with")
	}
	ver := birdVersionOf(e)
	if ver == "" {
		t.Fatalf("BIRD's version can't be read from show status:\n%s", e.birdc("show status"))
	}
	inPlace := birdInPlaceOK[ver]
	t.Logf("BIRD %s: a router id or area change is a %s", ver, map[bool]string{true: "configure", false: "daemon restart"}[inPlace])
	bx := e.b.Begin()
	bx.Add("/routing/bfd", obj{"name": "o", "scope": "interface", "interfaces": []string{"lan0"}})
	bx.Commit()
	x := e.b.Begin()
	for _, v := range []string{"2", "3"} {
		x.Set("/routing/ospf/interface", e.ifc[v], obj{"use-bfd": true})
	}
	x.Commit()
	sessions := func() string { return e.birdc("show bfd sessions") }
	if !poll(60*time.Second, func() bool { return strings.Count(sessions(), "Up") >= 2 }) {
		t.Fatalf("control: no BFD sessions up before the cases:\n%s", sessions())
	}
	for _, c := range []struct {
		name    string
		do      func() (string, bool)
		restart bool // the plan restarts the daemon
		action  bool
	}{
		{"router id changed", func() (string, bool) {
			x := e.b.Begin()
			x.Set("/routing/ospf/instance", e.inst["2"], obj{"router-id": "192.0.2.77"})
			r := x.commitAcked()
			return r.raw, r.Status == "applied"
		}, !inPlace, false},
		{"second area added", func() (string, bool) {
			x := e.b.Begin()
			a := x.Add("/routing/ospf/area", obj{"name": "second", "instance": e.inst["2"], "area-id": "1"})
			x.Add("/routing/ospf/interface", obj{"area": a, "interfaces": []string{"lan1"}})
			r := x.commitAcked()
			return r.raw, r.Status == "applied"
		}, !inPlace, false},
		{"restart action", func() (string, bool) {
			out := e.b.Action("/rest/routing/ospf/instance/"+e.inst["2"]+"/action/restart", obj{})
			return fmt.Sprint(out), true
		}, false, true},
		{"instance disabled", func() (string, bool) {
			x := e.b.Begin()
			x.Set("/routing/ospf/instance", e.inst["2"], obj{"disabled": true})
			r := x.commitAcked()
			return r.raw, r.Status == "applied"
		}, false, false},
	} {
		segs := segfaults()
		aborts := len(birdAborts())
		pid := bpidOf(e)
		oldSegs := segfaultsOf(pid)
		since := ospfV2Since(e)
		out, ok := c.do()
		time.Sleep(5 * time.Second)
		// The path that ended 3.2.4 is BIRD restarting the instance itself: a configure that did not restart it would
		// say nothing about that, so on a configure, and on the action, the protocol's state time has to move.
		if c.name != "instance disabled" && !c.restart && pid == bpidOf(e) {
			if now := ospfV2Since(e); since == "" || now == since {
				t.Errorf("%s: BIRD did not restart the OSPFv2 instance (show protocols since %q, now %q)", c.name, since, now)
			}
		}
		var newAborts []string
		if all := birdAborts(); len(all) >= aborts {
			newAborts = all[aborts:]
		} else {
			t.Fatalf("%s: the kernel log lost lines (%d aborts before, %d now): the count can't be read", c.name, aborts, len(all))
		}
		t.Logf("%s: ok=%v, BIRD pid %s -> %s, segfaults %d -> %d, aborts %d -> %d %v", c.name, ok, pid, bpidOf(e), segs, segfaults(), aborts, aborts+len(newAborts), newAborts)
		if !ok {
			t.Errorf("%s: did not apply: %s", c.name, out)
		}
		if c.restart && !strings.Contains(out, `"kind": "restart"`) {
			t.Errorf("%s: the plan does not restart the routing daemon: %s", c.name, out)
		}
		if !c.restart && !c.action && !strings.Contains(out, `"kind": "configure"`) {
			t.Errorf("%s: the plan is not a configure: %s", c.name, out)
		}
		if c.restart && pid == bpidOf(e) {
			t.Errorf("%s: the plan said restart and BIRD is the same process %s", c.name, pid)
		}
		if !c.restart && pid != bpidOf(e) {
			if c.action && !inPlace {
				t.Logf("%s: BIRD %s is a new process %s -> %s (known on this version, OSPF-BFD-ACTION-1)", c.name, ver, pid, bpidOf(e))
			} else {
				t.Errorf("%s: no daemon restart was planned and BIRD is a new process %s -> %s: it ended", c.name, pid, bpidOf(e))
			}
		}
		if len(newAborts) > 0 && !(c.action && !inPlace) {
			t.Errorf("%s: BIRD aborted: %v", c.name, newAborts)
		}
		// A planned restart stops the old process, and BIRD 3.2.4 ends in a segmentation fault when stopped with BFD
		// sessions (A-2761): that one is the stop, not a crash. Any other, of the new process or with no restart, is.
		// The image's BIRD (-r102) does not crash on that stop (A-3130), and requireBIRD's watch (A-3131) fails the test on any
		// BIRD crash, the planned stop's included: on 3.2.4 this test now fails at its end.
		crashes := segfaults() - segs
		if c.restart {
			crashes -= segfaultsOf(pid) - oldSegs
		}
		if crashes != 0 {
			t.Errorf("%s: BIRD crashed (%d)", c.name, crashes)
		}
		if bpidOf(e) == "" || strings.Contains(e.birdc("show status"), "BIRD") == false {
			t.Errorf("%s: BIRD does not answer afterwards", c.name)
		}
		if c.name != "instance disabled" && !poll(120*time.Second, func() bool { return strings.Contains(e.section("show ospf neighbors", "2"), "Full") }) {
			t.Errorf("%s: no full adjacency afterwards", c.name)
		}
	}
}

// nbProtos is a neighbour BIRD with one session to each of the box's peers, exporting its static routes to the box.
func nbProtos(extra string) string {
	return `protocol static s4 { ipv4; route 192.0.2.0/24 blackhole; route 198.18.4.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:300::/48 blackhole; route 2001:db8:400::/48 blackhole; }
protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; bfd on; ipv4 { import all; export all; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export all; }; }
` + extra
}

func (l *nbLab) routesOfBox(table string) string { return l.birdc("show route table " + table) }

// TestP5FilterInvertOnBothFamilies: a chain that says "reject everything but this IPv4 prefix" has to reject
// the IPv6 routes too, which an inverted row of one family's prefixes used to leave out of the IPv6 function. The
// neighbour sends two IPv4 and two IPv6 routes; the IPv4 one inside the prefix is the positive control (kept), the one
// outside is rejected, and so are both IPv6 routes. With rov: guard off, rov=yes on a route a ROA makes invalid is
// still rejected, and rov=no keeps it.
func TestP5FilterInvertOnBothFamilies(t *testing.T) {
	l := newNbLab(t)
	l.nbConf(nbProtos(""))
	x := l.b.Begin()
	x.Add("/routing/filter", obj{"chain": "inv", "match-prefix": []string{"192.0.2.0/24"}, "match-invert": true, "action": "reject"})
	x.Add("/routing/filter", obj{"chain": "inv", "action": "accept"})
	x.Commit()
	l.set("/routing/bgp/peer", obj{"in-filter": "inv"})
	has := func(table, prefix string) bool { return strings.Contains(l.routesOfBox(table), prefix) }
	if !poll(90*time.Second, func() bool { return has("master4", "192.0.2.0/24") }) {
		t.Fatalf("control: the IPv4 route inside the prefix is not accepted:\n%s\n%s", l.routesOfBox("master4"), l.birdc("show protocols"))
	}
	time.Sleep(5 * time.Second)
	if has("master4", "198.18.4.0/24") {
		t.Errorf("IPv4 outside the prefix was accepted:\n%s", l.routesOfBox("master4"))
	}
	if !poll(30*time.Second, func() bool { return strings.Contains(l.birdc("show protocols"), "Established") }) {
		t.Fatalf("no session:\n%s", l.birdc("show protocols"))
	}
	for _, p := range []string{"2001:db8:300::/48", "2001:db8:400::/48"} {
		if has("master6", p) {
			t.Errorf("IPv6 %s accepted by a chain that rejects all but an IPv4 prefix:\n%s", p, l.routesOfBox("master6"))
		}
	}
	// A static ROA makes 192.0.2.0/24 from AS 64500 invalid.
	l.set("/routing/bgp/peer", obj{"in-filter": "all"})
	rx := l.b.Begin()
	rx.Add("/routing/rpki", obj{"name": "cache", "remote": "192.0.2.50"}) // the rejection needs a cache beside the ROAs
	rx.Add("/routing/rpki/roa", obj{"prefix": "192.0.2.0/24", "max-length": 24, "as": 64999})
	rx.Add("/routing/rpki/roa", obj{"prefix": "2001:db8:300::/48", "max-length": 48, "as": 64999})
	rx.Commit()
	for _, c := range []struct {
		name string
		o    obj
		want bool
	}{
		{"guard off, rov yes", obj{"guard": false, "rov": "yes"}, false},
		{"guard off, rov no (control)", obj{"guard": false, "rov": "no"}, true},
	} {
		l.set("/routing/bgp/peer", c.o)
		ok := poll(60*time.Second, func() bool { return has("master4", "192.0.2.0/24") && has("master6", "2001:db8:300::/48") })
		if c.want && !ok {
			t.Errorf("%s: the invalid routes were not kept:\n%s%s", c.name, l.routesOfBox("master4"), l.routesOfBox("master6"))
		}
		if !c.want {
			time.Sleep(10 * time.Second)
			if has("master4", "192.0.2.0/24") || has("master6", "2001:db8:300::/48") {
				t.Errorf("%s: an RPKI-invalid route is in the table:\n%s%s", c.name, l.routesOfBox("master4"), l.routesOfBox("master6"))
			}
		}
	}
}

// TestP5DefaultPlaceholders: one peer on default-originate=always must not make another peer's
// if-installed announce a default the box does not have. Two IPv4 peers to two neighbour addresses and the box has no
// default route; the IPv6 pair is the same. The control is the peer on always, whose neighbour does receive it.
func TestP5DefaultPlaceholders(t *testing.T) {
	l := newNbLab(t)
	const far4b, far6b = "203.0.113.5", "2001:db8:a::5"
	l.isp.IP("addr", "add", far4b+"/29", "dev", "isp0")
	l.isp.IP("-6", "addr", "add", far6b+"/64", "dev", "isp0", "nodad")
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }
protocol bgp c4 { local ` + far4b + ` as 64500; neighbor ` + bfdBox4b + ` external; ipv4 { import all; export none; }; }
protocol bgp c6 { local ` + far6b + ` as 64500; neighbor ` + bfdBox6b + ` external; ipv6 { import all; export none; }; }`)
	x := l.b.Begin()
	x.Add("/routing/bgp/peer", obj{"name": "c4", "template": l.tmpl, "remote-address": far4b, "remote-as": 64500, "local-address": bfdBox4b, "default-originate": "if-installed"})
	x.Add("/routing/bgp/peer", obj{"name": "c6", "template": l.tmpl, "remote-address": far6b, "remote-as": 64500, "local-address": bfdBox6b, "default-originate": "if-installed"})
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"default-originate": "always"})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"default-originate": "always"})
	x.Commit()
	nb := func(cmd string) string { return bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), cmd) }
	if !poll(90*time.Second, func() bool {
		return strings.Contains(nb("show route protocol b4"), "0.0.0.0/0") && strings.Contains(nb("show route protocol b6"), "::/0")
	}) {
		t.Fatalf("control: the peers on always did not send a default:\n%s\n%s", nb("show route"), nb("show protocols"))
	}
	if !poll(60*time.Second, func() bool {
		return strings.Count(nb("show protocols"), "Established") >= 4
	}) {
		t.Fatalf("the if-installed sessions are not up:\n%s", nb("show protocols"))
	}
	time.Sleep(10 * time.Second)
	if out := nb("show route protocol c4"); strings.Contains(out, "0.0.0.0/0") {
		t.Errorf("an if-installed IPv4 peer announced a default the box does not have:\n%s", out)
	}
	if out := nb("show route protocol c6"); strings.Contains(out, "::/0") {
		t.Errorf("an if-installed IPv6 peer announced a default the box does not have:\n%s", out)
	}
}

// TestP5FirstCacheIsAConfigure: the first RPKI cache and the first table of its own are configures: BIRD
// is the same process and the session keeps its uptime. A BFD interface block for another interface must not take the
// BGP session's BFD off the catalogue defaults: its intervals read 300 ms from BIRD.
func TestP5FirstCacheIsAConfigure(t *testing.T) {
	l := newNbLab(t)
	l.nbConf(nbProtos("protocol bfd { interface \"*\" { min rx interval 100 ms; min tx interval 100 ms; }; multihop { min rx interval 100 ms; min tx interval 100 ms; }; }\n"))
	pid := func() string {
		raw, _ := os.ReadFile(filepath.Join(l.b.dir, "bird-run", "bird.pid"))
		return strings.TrimSpace(string(raw))
	}
	if !poll(60*time.Second, func() bool { return strings.Contains(l.birdc("show protocols"), "Established") }) {
		t.Fatalf("no session:\n%s", l.birdc("show protocols"))
	}
	was := pid()
	x := l.b.Begin()
	x.Add("/routing/rpki", obj{"name": "cache", "remote": "192.0.2.50"})
	x.Commit()
	time.Sleep(5 * time.Second)
	if got := pid(); got != was {
		t.Errorf("the first cache restarted BIRD: pid %s, was %s", got, was)
	}
	tx := l.b.Begin()
	tbl := tx.Add("/routing/table", obj{"name": "alt"})
	tx.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"routing-table": tbl})
	tx.Commit()
	time.Sleep(5 * time.Second)
	if got := pid(); got != was {
		t.Errorf("the first table of its own restarted BIRD: pid %s, was %s", got, was)
	}
	if !poll(60*time.Second, func() bool { return strings.Contains(l.birdc("show protocols"), "Established") }) {
		t.Errorf("no session after the table change:\n%s", l.birdc("show protocols"))
	}
	bx := l.b.Begin()
	bx.Add("/routing/bfd", obj{"name": "other", "scope": "interface", "interfaces": []string{"dummy9"}})
	bx.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"use-bfd": "yes"})
	bx.Commit()
	if !poll(60*time.Second, func() bool { return strings.Contains(l.birdc("show bfd sessions all"), "Up") }) {
		t.Fatalf("no BFD session:\n%s", l.birdc("show bfd sessions all"))
	}
	if out := l.birdc("show bfd sessions all"); !strings.Contains(out, "Min RX interval:    0.300") {
		t.Errorf("a session no block matches is not on the catalogue defaults (300 ms):\n%s", out)
	}
}

// TestBGPAutoSourceIgnoresTheDefaultRoute: with local-address auto, a neighbour whose own route goes and a
// default route is left must not have its session rewritten to the default route's address. The control: the kernel's
// answer for the neighbour really is the default route's address (read from `ip route get`), and with the route back
// the source is what it was. IPv4 and IPv6.
func TestBGPAutoSourceIgnoresTheDefaultRoute(t *testing.T) {
	e := newBGPLab(t)
	e.b.NS.IP("link", "add", "dummy9", "type", "dummy")
	e.b.NS.IP("link", "set", "dummy9", "up")
	e.b.NS.IP("addr", "add", "198.51.100.200/24", "dev", "dummy9")
	e.b.NS.IP("-6", "addr", "add", "2001:db8:c8::1/64", "dev", "dummy9", "nodad")
	e.b.NS.IP("route", "add", "default", "dev", "dummy9")
	e.b.NS.IP("-6", "route", "add", "default", "dev", "dummy9")
	read := func(f family) string { return birdLabel("Source address")(e, f) }
	for _, f := range both {
		if !poll(90*time.Second, func() bool { return read(f) == e.kernelSrc(f) && read(f) != "" }) {
			t.Fatalf("%s: BIRD's source %q, the kernel's %q before the route goes", f.name, read(f), e.kernelSrc(f))
		}
	}
	was := map[string]string{"ipv4": read(ipv4), "ipv6": read(ipv6)}
	// The neighbour's own route goes, as far as the lookup is concerned: its address is looked up in a table that holds
	// only a default route.
	e.b.NS.IP("route", "add", "default", "dev", "dummy9", "table", "99")
	e.b.NS.IP("-6", "route", "add", "default", "dev", "dummy9", "table", "99")
	e.b.NS.IP("rule", "add", "to", bgpFar4, "lookup", "99", "priority", "50")
	e.b.NS.IP("-6", "rule", "add", "to", bgpFar6, "lookup", "99", "priority", "50")
	defer func() {
		e.b.NS.IP("rule", "del", "to", bgpFar4, "lookup", "99", "priority", "50")
		e.b.NS.IP("-6", "rule", "del", "to", bgpFar6, "lookup", "99", "priority", "50")
	}()
	for _, f := range both {
		got := e.kernelSrc(f)
		if got == was[f.name] || got == "" {
			t.Fatalf("%s: control: the kernel's source did not move to the default route's address: %q, was %q", f.name, got, was[f.name])
		}
	}
	// The session itself drops with the route; what matters is the config the box wrote for it.
	time.Sleep(25 * time.Second)
	conf := birdConfOf(e.b.dir)
	for _, a := range []string{"198.51.100.200", "2001:db8:c8::1"} {
		if strings.Contains(conf, a) {
			t.Errorf("the session was rewritten to the default route's address %s: %s", a, conf)
		}
	}
	for _, f := range both {
		if !strings.Contains(conf, "source address "+was[f.name]) {
			t.Errorf("%s: the config lost the applied source address %s: %s", f.name, was[f.name], conf)
		}
	}
}
