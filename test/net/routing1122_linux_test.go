//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Pre-M8 routing fixes (routing-1122): a use-bfd change on an OSPF interface, and the other lab cases of this branch.

// TestOSPFUseBFDChange turns use-bfd on and off for live OSPF interfaces after a BFD row exists, which made BIRD abort
// its reconfigure (OSPF-BFD-LOCK-1). The commit has to apply, BIRD has to be the same process afterwards, and the
// neighbour's BFD session with the box has to come up with the setting and go with it; before it, with the neighbour
// asking and the box not, there is no session (the control). OSPFv2 is read from the neighbour's BFD peers; OSPFv3 from
// BIRD's own session list, as the neighbour's v3 BFD peer is a link-local one.
func TestOSPFUseBFDChange(t *testing.T) {
	// The neighbour runs BFD and asks for it on both versions from the start; the box has no use-bfd yet.
	e := newOSPFLabWith(t, map[string]string{"bfdd": "bfd\n", "ospfd+": "interface n0\n ip ospf bfd\n", "ospf6d+": "interface n0\n ipv6 ospf6 bfd\n"})
	if !e.up(t, 150*time.Second) {
		t.Fatal("no adjacency to start with")
	}
	bx := e.b.Begin()
	bx.Add("/routing/bfd", obj{"name": "o", "scope": "interface", "interfaces": []string{"lan0"}})
	bx.Commit()
	time.Sleep(8 * time.Second)
	bpid := func() string {
		raw, _ := os.ReadFile(filepath.Join(e.b.dir, "bird-run", "bird.pid"))
		return strings.TrimSpace(string(raw))
	}
	pid := bpid()
	sessions := func() string { return e.birdc("show bfd sessions") }
	if got := frrBFDOfBox(e, "2"); got == "up" {
		t.Fatalf("control: the neighbour's BFD session with the box is up before use-bfd is set: %s", got)
	}
	if s := sessions(); strings.Contains(s, "Up") {
		t.Fatalf("control: BIRD has a BFD session up before use-bfd is set:\n%s", s)
	}
	set := func(on any) *Report {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/interface", e.ifc[v], obj{"use-bfd": on})
		}
		return x.commitAcked()
	}
	r := set(true)
	if r.Status != "applied" {
		t.Fatalf("use-bfd on: %s\n%s\n%s", r.Status, r, e.b.Log())
	}
	if !poll(60*time.Second, func() bool { return frrBFDOfBox(e, "2") == "up" }) {
		t.Errorf("use-bfd on: the neighbour's BFD session with the box is %q\n%s", frrBFDOfBox(e, "2"), sessions())
	}
	if !poll(60*time.Second, func() bool { return strings.Count(sessions(), "Up") >= 2 }) {
		t.Errorf("use-bfd on: BIRD has %d BFD sessions up, want one for each OSPF version\n%s", strings.Count(sessions(), "Up"), sessions())
	}
	if bpid() != pid {
		t.Errorf("BIRD is a different process after the change: %s, was %s", bpid(), pid)
	}
	if !e.up(t, 150*time.Second) {
		t.Errorf("use-bfd on: no full adjacency after the change")
	}
	r = set(nil)
	if r.Status != "applied" {
		out, _ := e.b.NS.Try("sh", "-c", "tail -n 400 /var/log/messages | grep -i -e bird -e ospf -e bfd | tail -n 40")
		t.Fatalf("use-bfd off: %s\n%s\nBIRD's log:\n%s\nconf:\n%s", r.Status, r, out, birdConfOf(e.b.dir))
	}
	if !poll(60*time.Second, func() bool { return frrBFDOfBox(e, "2") != "up" }) {
		t.Errorf("use-bfd off: the neighbour's BFD session with the box is still %q", frrBFDOfBox(e, "2"))
	}
	// A BIRD the lab has shown take it (3.4.0, ten runs, A-2761) makes the change inside the configure and stays the same
	// process; any other version restarts the daemon, as it crashed dropping a live BFD session (3.2.4).
	tested := false
	if f := strings.Fields(e.birdc("show status")); len(f) > 0 {
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "BIRD" && f[i+1] == "3.4.0" {
				tested = true
			}
		}
	}
	if tested && bpid() != pid {
		t.Errorf("BIRD is a different process after use-bfd went off with BFD sessions up: %s, was %s; the tested version takes it in the configure", bpid(), pid)
	}
	if !tested && bpid() == pid {
		t.Errorf("BIRD is the same process after use-bfd went off with BFD sessions up on a version the lab has not tested: the daemon is to be restarted")
	}
	if !e.up(t, 150*time.Second) {
		t.Errorf("use-bfd off: no full adjacency after the restart")
	}
	if n := strings.Count(sessions(), "Up"); n != 0 {
		t.Errorf("use-bfd off: BIRD still has %d BFD sessions up\n%s", n, sessions())
	}
}

func init() {
	coveredBy(map[string]string{
		"/routing/ospf/interface use-bfd": "TestOSPFUseBFDChange: with the neighbour running BFD and asking for it on OSPFv2 and OSPFv3, no BFD session is up until use-bfd is set (BIRD's and the neighbour's lists), then the neighbour's session with the box and BIRD's two (IPv4 and the IPv6 link-local one) are up and the same BIRD process runs; turned off, the change is made inside the configure with the same process on the tested BIRD and the daemon is restarted on any other, and no session is left (BIRD 3.2.4 crashes dropping a live BFD session)",
	})
}

// birdConfOf is the config the box's BIRD was last given, for a failure message.
func birdConfOf(dir string) string {
	var out string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "bird.conf" {
			b, _ := os.ReadFile(p)
			out += p + ":\n" + string(b)
		}
		return nil
	})
	return out
}

// txAlarmRaised says the box has the bgp-tx-queue alarm for the named peer.
func txAlarmRaised(l *nbLab, peer string) bool {
	_, data := l.b.do("GET", "/rest/alarm", "", nil)
	for _, ln := range strings.Split(strings.ReplaceAll(string(data), "},{", "}\n{"), "\n") {
		if strings.Contains(ln, `"bgp-tx-queue:`+peer+`"`) {
			return true
		}
	}
	return false
}

// routeBatch writes the lines of a batch of `ip route add` commands into a file and runs it in the box's namespace.
func (l *nbLab) routeBatch(fam, name string, lines []string) {
	l.t.Helper()
	f := filepath.Join(l.dir, name)
	if err := os.WriteFile(f, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		l.t.Fatal(err)
	}
	l.b.NS.Run("ip", fam, "-batch", f)
}

// TestBGPTxQueueAlarm has a neighbour that completes the session and then never reads, and enough routes for the
// box to send that its queue to the neighbour passes tx-size-warning (the daemon itself raises nothing). The box's
// send buffer is made 4 MiB from the start, so the routes queue in the connection and BIRD's own number stays one packet. IPv4 and IPv6, each with its
// controls: no routes (nothing queued, no alarm), and a warning above what is queued (queued, no alarm).
func TestBGPTxQueueAlarm(t *testing.T) {
	l := newNbLab(t)
	e := l.env()
	// A send buffer of 4 MiB from the start: the connection of a neighbour that stopped reading holds what it is given, up to it.
	l.b.NS.Run("sysctl", "-w", "net.ipv4.tcp_wmem=4194304 4194304 4194304")
	l.speaker("sink", bfdFar4)
	l.speaker("sink", bfdFar6)
	l.set("/routing/bgp/peer", obj{"tx-size-warning": "1M", "redistribute": []string{"static"}, "out-filter": "all"})
	for _, f := range both {
		f := f
		if !poll(90*time.Second, func() bool { return birdLabel("BGP state")(e, f) == "Established" }) {
			t.Fatalf("%s: the session to the sink is %q", f.name, birdLabel("BGP state")(e, f))
		}
	}
	pending := func(f family) int64 {
		var n int64
		fmt.Sscanf(birdLabel("TX pending")(e, f), "%d", &n)
		return n
	}
	// The controls first: nothing to send, nothing queued, no alarm.
	for _, f := range both {
		if n := pending(f); n != 0 || txAlarmRaised(l, f.pick("a4", "a6")) {
			t.Errorf("%s: before any route: %d bytes queued, alarm %v", f.name, n, txAlarmRaised(l, f.pick("a4", "a6")))
		}
	}
	var v4, v6 []string
	for i := 0; i < 270000; i++ {
		v4 = append(v4, fmt.Sprintf("route add 10.%d.%d.%d/32 dev lo proto static", 64+i>>16, i>>8&255, i&255))
	}
	for i := 0; i < 150000; i++ {
		v6 = append(v6, fmt.Sprintf("route add 2001:db8:%x:%x::/64 dev lo proto static", 0x100+i>>16, i&0xffff))
	}
	l.routeBatch("-4", "v4.batch", v4)
	l.routeBatch("-6", "v6.batch", v6)
	for _, f := range both {
		f := f
		peer := f.pick("a4", "a6")
		if !poll(60*time.Second, func() bool { return txAlarmRaised(l, peer) }) {
			_, raw := l.b.do("GET", "/rest/alarm", "", nil)
			t.Logf("the alarms: %s", raw)
			t.Errorf("%s: no bgp-tx-queue alarm with %d bytes queued and the warning at 1 MiB; the session is %q", f.name, pending(f), birdLabel("BGP state")(e, f))
		}
		out, _ := l.b.NS.Try("ss", "-tn", "state", "established", "( sport = :179 or dport = :179 )")
		t.Logf("%s: BIRD's TX pending is %q; the kernel's queue: %s", f.name, birdLabel("TX pending")(e, f), out)
	}
	// The same queue under a warning above it is no alarm.
	l.set("/routing/bgp/peer", obj{"tx-size-warning": "2000M"})
	for _, f := range both {
		f := f
		peer := f.pick("a4", "a6")
		if !poll(60*time.Second, func() bool { return !txAlarmRaised(l, peer) }) {
			t.Errorf("%s: the alarm stays with the warning at 2000 MiB and %d bytes queued", f.name, pending(f))
		}
	}
}

// nbASPath is the AS path the neighbour (a second BIRD) holds for a prefix it learned from the box, or "none".
func (l *nbLab) nbASPath(prefix string) string {
	out := bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), "show route all for "+prefix)
	for _, ln := range strings.Split(out, "\n") {
		if _, v, ok := strings.Cut(ln, "bgp_path:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "none"
}

// TestBGPConfedOutputPrepend reads output-prepend to a peer outside a confederation: the AS the neighbour sees is the
// confederation's, so that is what is prepended, and the box's sub-AS never reaches it (BGP-CONFED-PREPEND-1). The
// control is the same prepend with no confederation, which carries the box's own AS. IPv4 and IPv6.
func TestBGPConfedOutputPrepend(t *testing.T) {
	l := newNbLab(t)
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }`)
	const p4, p6 = "192.0.2.0/24", "2001:db8:300::/48"
	nx := l.b.Begin()
	nx.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"output-prepend": 2, "network": []string{p4}})
	nx.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"output-prepend": 2, "network": []string{p6}})
	nx.Commit()
	read := func(want string) map[string]string {
		out := map[string]string{}
		for prefix, name := range map[string]string{p4: "ipv4", p6: "ipv6"} {
			poll(90*time.Second, func() bool { return l.nbASPath(prefix) == want })
			out[name] = l.nbASPath(prefix)
		}
		return out
	}
	// The control: no confederation, the box's own AS in front and twice more.
	if got := read("64512 64512 64512"); got["ipv4"] != "64512 64512 64512" || got["ipv6"] != "64512 64512 64512" {
		nbctl := filepath.Join(l.dir, "nb.ctl")
		nbOut, _ := os.ReadFile(filepath.Join(l.dir, "nb.out"))
		t.Fatalf("without a confederation the neighbour holds %v, not three of the box's AS; protocols: %s; routes: %s; out: %s; box: %s", got, bfdBirdc(l.isp, nbctl, "show protocols all"), bfdBirdc(l.isp, nbctl, "show route all"), nbOut, l.birdc("show protocols"))
	}
	x := l.b.Begin()
	x.Set("/routing/bgp/instance", l.inst, obj{"confederation": 64700})
	x.Commit()
	if got := read("64700 64700 64700"); got["ipv4"] != "64700 64700 64700" || got["ipv6"] != "64700 64700 64700" {
		t.Errorf("in a confederation the neighbour outside it holds %v, not three of the confederation's AS", got)
	}
}

// TestNexthopOnLinkRouteGateway: a nexthop whose gateway no address on its interface holds is not in the kernel
// and says gateway-unreachable; once a route with no gateway of its own (an interface route) covers the gateway, the kernel
// takes it and so does the product, which puts the nexthop in with no other change (NEXTHOP-ONLINK-ROUTE-1). A second
// nexthop, with a gateway no route reaches, stays out throughout: the control that the probe does not say yes to everything
// (a plain route get with an output interface does, which the probe avoids with a FIB match). IPv4 and IPv6.
func TestNexthopOnLinkRouteGateway(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "lan0", far, "eth0")
			b.Start()
			x := b.Begin()
			x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "lan0", "no-dad": true})
			covered := f.pick("198.51.100.77", "2001:db8:77::9")
			stray := f.pick("203.0.113.77", "2001:db8:88::9")
			x.Add("/routing/nexthop", obj{"name": "via-route", "gateway": covered, "interface": "lan0"})
			x.Add("/routing/nexthop", obj{"name": "via-nothing", "gateway": stray, "interface": "lan0"})
			x.Commit()
			reason := func(name string) string {
				v, _ := b.Status("/routing/nexthop", name)["inactive-reason"].(string)
				return v
			}
			if got := reason("via-route"); got != "gateway-unreachable" {
				t.Fatalf("before the route: %q, want gateway-unreachable", got)
			}
			if got := nexthops(b.NS); len(got) != 0 {
				t.Fatalf("before the route the kernel has %v", got)
			}
			y := b.Begin()
			y.Add(f.route(), obj{"dst-address": f.pick("198.51.100.64/26", "2001:db8:77::/64"), "gateway": []string{"lan0"}})
			y.Commit()
			eventually(t, 60*time.Second, "the nexthop through the on-link route is in the kernel", func() bool {
				return len(nexthops(b.NS)) == 1 && reason("via-route") == ""
			})
			if got := reason("via-nothing"); got != "gateway-unreachable" {
				t.Errorf("the nexthop no route reaches: %q, want gateway-unreachable", got)
			}
		})
	}
}
