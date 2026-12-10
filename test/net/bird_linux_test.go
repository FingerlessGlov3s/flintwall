//go:build linux

package nettest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	birdrecon "flintwall.org/flintwall/internal/recon/bird"
)

// M11's first network tests: BIRD on the box, FRR on the far side (A-363), in namespaces. Each deny
// has its control, and each runs on both families. PPPoE and L2TP under the sessions are the next
// round's: here the WANs are plain links, which is enough to prove the generated config, the
// kernel's metrics, the guard, failover and that an unrelated commit disturbs nothing.

// frr is FRR's daemons in one namespace, sharing a zebra.
type frr struct {
	ns  *NS
	dir string
}

func frrBin(name string) string {
	for _, d := range []string{"/usr/lib/frr", "/usr/sbin"} {
		if p := filepath.Join(d, name); fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func requireBIRD(t *testing.T) {
	t.Helper()
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird: install the package build-bird.sh makes")
	}
	if frrBin("bgpd") == "" || frrBin("zebra") == "" {
		prereq(t, "GAP: no FRR: apk add frr")
	}
	// FRR's daemons refuse to start unless the user running them is in frrvty.
	if out, _ := exec.Command("id", "-nG", "root").CombinedOutput(); !strings.Contains(" "+string(out)+" ", " frrvty") {
		prereq(t, "GAP: root isn't in group frrvty, which FRR needs: addgroup root frrvty")
	}
	if _, err := exec.Command("id", "bird").CombinedOutput(); err != nil {
		prereq(t, "GAP: no bird user: addgroup -S bird && adduser -S -D -H -G bird bird")
	}
	// Any BIRD crash from here to the end of the test's teardown fails it (A-3131).
	watchBirdCrashes(t)
}

// startFRR runs zebra and the named daemons in a namespace, with conf as each one's config.
func startFRR(t *testing.T, ns *NS, confs map[string]string) *frr {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	f := &frr{ns: ns, dir: dir}
	t.Cleanup(f.stop)
	daemons := []string{"zebra"}
	for d := range confs {
		if d != "zebra" {
			daemons = append(daemons, d)
		}
	}
	for _, d := range daemons {
		path := filepath.Join(dir, d+".conf")
		os.WriteFile(path, []byte(confs[d]), 0o644)
		// Daemonised with its output in a file, its own session and no pipe of ours: round 1 hung 18
		// minutes on a zebra holding the harness's output pipe open. And a deadline on starting.
		log, err := os.Create(filepath.Join(dir, d+".log"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns.Name, frrBin(d), "-d", "-u", "root", "-g", "root", "-f", path,
			"-i", filepath.Join(dir, d+".pid"), "-z", filepath.Join(dir, "zserv.api"), "--vty_socket", dir)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, log, log
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		err = cmd.Run()
		cancel()
		log.Close()
		if err != nil {
			data, _ := os.ReadFile(filepath.Join(dir, d+".log"))
			t.Fatalf("starting FRR's %s: %v\n%s", d, err, data)
		}
		time.Sleep(300 * time.Millisecond)
	}
	return f
}

// stop ends the daemons this FRR started, by the pid each wrote in its pid file, after checking the pid is
// still one of FRR's. They are daemonised in their own session, so nothing else ends them: left running, they
// keep the mounts of the namespace they started in, which holds up the update tests' export of the lab pool
// (they then skip with "pool is busy").
func (f *frr) stop() {
	files, _ := filepath.Glob(filepath.Join(f.dir, "*.pid"))
	for _, pf := range files {
		data, err := os.ReadFile(pf)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 1 {
			continue
		}
		cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if !strings.Contains(string(cmdline), "/frr/") || !strings.Contains(string(cmdline), f.dir) {
			continue
		}
		syscall.Kill(pid, syscall.SIGTERM)
		for i := 0; i < 50; i++ {
			if syscall.Kill(pid, 0) != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if syscall.Kill(pid, 0) == nil {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// vtysh asks a daemon of this FRR.
func (f *frr) vtysh(cmd string) string {
	out, _ := f.ns.Try("vtysh", "--vty_socket", f.dir, "-c", cmd)
	return out
}

// ispBGP is an FRR peer of AS as: it announces a default on both families, and the prefixes given.
func ispBGP(as int, routerID, boxV4, boxV6 string, extra ...string) string {
	nets := ""
	for _, n := range extra {
		af := "ipv4"
		if strings.Contains(n, ":") {
			af = "ipv6"
		}
		nets += fmt.Sprintf(" address-family %s unicast\n  network %s\n exit-address-family\n", af, n)
	}
	return fmt.Sprintf(`hostname isp%d
router bgp %d
 bgp router-id %s
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor %s remote-as 64512
 neighbor %s remote-as 64512
 neighbor %s timers 3 9
 neighbor %s timers 3 9
 address-family ipv4 unicast
  neighbor %s activate
  neighbor %s default-originate
  no neighbor %s activate
 exit-address-family
 address-family ipv6 unicast
  neighbor %s activate
  neighbor %s default-originate
 exit-address-family
%s`, as, as, routerID, boxV4, boxV6, boxV4, boxV6, boxV4, boxV4, boxV6, boxV6, boxV6, nets)
}

// birdTopology is the box with two WANs to two FRR peers in different ASes, as T-BGP-1 has them,
// each with its own link and session per family.
type birdTopology struct {
	b          *Box
	ispA, ispB *NS
	fa, fb     *frr
	x          *Tx
	peers      []string
}

func newBirdTopology(t *testing.T) *birdTopology {
	requireBIRD(t)
	tp := &birdTopology{b: newBox(t, "fw"), ispA: newNS(t, "ispa"), ispB: newNS(t, "ispb")}
	veth(t, tp.b.NS, "wan0", tp.ispA, "isp0")
	veth(t, tp.b.NS, "wan1", tp.ispB, "isp0")
	for _, ns := range []*NS{tp.ispA, tp.ispB} {
		// An administrative down flushes an interface's IPv6 addresses unless keep_addr_on_down is on
		// (addrconf_ifdown). Round 4's failback waited for an IPv6 session to an address ispA no longer
		// had. The box sets it on its own interfaces; the far side is told here.
		ns.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	}
	tp.ispA.IP("addr", "add", "203.0.113.1/30", "dev", "isp0")
	tp.ispA.IP("-6", "addr", "add", "2001:db8:a::1/64", "dev", "isp0", "nodad")
	tp.ispB.IP("addr", "add", "203.0.113.5/30", "dev", "isp0")
	tp.ispB.IP("-6", "addr", "add", "2001:db8:b::1/64", "dev", "isp0", "nodad")
	tp.fa = startFRR(t, tp.ispA, map[string]string{"bgpd": ispBGP(64500, "203.0.113.1", "203.0.113.2", "2001:db8:a::2", "10.0.0.0/8", "198.18.0.0/24")})
	tp.fb = startFRR(t, tp.ispB, map[string]string{"bgpd": ispBGP(64501, "203.0.113.5", "203.0.113.6", "2001:db8:b::2")})
	tp.b.Start()
	x := tp.b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/128", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": "203.0.113.2/30", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a::2/64", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": "203.0.113.6/30", "interface": "wan1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:b::2/64", "interface": "wan1"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	for _, c := range []struct {
		chain string
		pref  int
	}{{"from-a", 200}, {"from-b", 100}} {
		x.Add("/routing/filter", obj{"chain": c.chain, "match-prefix": []string{"0.0.0.0/0"}, "set-local-pref": c.pref, "action": "accept"})
		x.Add("/routing/filter", obj{"chain": c.chain, "match-prefix": []string{"::/0"}, "set-local-pref": c.pref, "action": "accept"})
	}
	for _, p := range []struct {
		name, addr string
		as         int
		chain, dev string
	}{
		{"a4", "203.0.113.1", 64500, "from-a", "wan0"}, {"a6", "2001:db8:a::1", 64500, "from-a", "wan0"},
		{"b4", "203.0.113.5", 64501, "from-b", "wan1"}, {"b6", "2001:db8:b::1", 64501, "from-b", "wan1"},
	} {
		tp.peers = append(tp.peers, x.Add("/routing/bgp/peer", obj{"name": p.name, "instance": inst, "remote-address": p.addr, "remote-as": p.as,
			"in-filter": p.chain, "source-interface": p.dev, "hold-time": 9, "keepalive-time": 3}))
	}
	tp.x = x
	return tp
}

func (tp *birdTopology) established(t *testing.T, names ...string) {
	t.Helper()
	eventually(t, 60*time.Second, "sessions "+strings.Join(names, ", ")+" established", func() bool {
		up := map[string]bool{}
		for _, r := range tp.b.Rows("/rest/routing/bgp/session") {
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
}

// T-BGP-1's plain-link half: defaults learned at BGP's metric from the primary, on both families;
// the primary lost, and the backup's default takes over; the primary back, and it returns.
func TestBGPDefaultsAndFailover(t *testing.T) {
	tp := newBirdTopology(t)
	tp.x.Commit()
	tp.established(t, "a4", "a6", "b4", "b6")
	// Four sessions up, two families: the BGP status holds to its declared types (A-3462).
	assertStatusTypes(t, tp.b)
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+" default by the primary, at metric 20006", func() bool {
			r := tp.b.NS.route(f, "main", "default", 20006)
			return r != nil && r["protocol"] == "bird" && fmt.Sprint(r["dev"]) == "wan0"
		})
	}
	// The kernel has one BGP default per family: the backup's lost on local-pref inside BIRD.
	for _, f := range both {
		n := 0
		for _, r := range tp.b.NS.routes(f, "main") {
			if r["dst"] == "default" && r["protocol"] == "bird" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d BGP defaults in main, want 1", f.name, n)
		}
	}
	// Failover: the primary's link goes.
	tp.ispA.IP("link", "set", "isp0", "down")
	start := time.Now()
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+" default by the backup", func() bool {
			r := tp.b.NS.route(f, "main", "default", 20006)
			return r != nil && fmt.Sprint(r["dev"]) == "wan1"
		})
	}
	t.Logf("failover took %s with hold time 9 s and no BFD", time.Since(start).Round(time.Second))
	// Failback. ispA's addresses must have survived its link going down, or the test, not the box,
	// is what failed (round 4).
	tp.ispA.IP("link", "set", "isp0", "up")
	for _, a := range []string{"203.0.113.1/30", "2001:db8:a::1/64"} {
		if !contains(tp.ispA.Addrs("isp0"), a) {
			t.Fatalf("ispA lost %s over its link going down: %v", a, tp.ispA.Addrs("isp0"))
		}
	}
	// A link lost while Established is an error to BIRD: bgp_neigh_notify (proto/bgp/bgp.c) calls
	// bgp_update_startup_delay, so the session's next start waits error-wait-time's minimum, 60 s by
	// default, counted from the link going down. Failback is that, plus a connect and the routes: 90 s
	// from the link going down covers it, and a failback much faster than 60 s would mean the delay
	// isn't written.
	for _, f := range both {
		f := f
		tp.waitDefault(t, f, "wan0", start.Add(90*time.Second), f.name+" default by the primary again")
		if took := time.Since(start); took < 50*time.Second {
			t.Errorf("%s failed back after %s, inside error-wait-time's 60 s minimum", f.name, took.Round(time.Second))
		}
	}
}

// waitDefault waits until the family's BGP default at 20006 leaves by dev, and if it doesn't by the
// deadline, says why it might not have: the sessions as the box sees them, the far ends' addresses,
// and BIRD's routes in the kernel.
func (tp *birdTopology) waitDefault(t *testing.T, f family, dev string, deadline time.Time, what string) {
	t.Helper()
	start := time.Now()
	for time.Now().Before(deadline) {
		if r := tp.b.NS.route(f, "main", "default", 20006); r != nil && fmt.Sprint(r["dev"]) == dev {
			t.Logf("%s: after %s", what, time.Since(start).Round(10*time.Millisecond))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, r := range tp.b.Rows("/rest/routing/bgp/session") {
		t.Logf("session %v: state %v, last error %q, error wait %v, connect delay %v, uptime %v", r["name"], r["state"], r["last-error"],
			r["error-wait-timer"], r["connect-delay-timer"], r["uptime"])
	}
	t.Logf("ispA isp0: %v; ispB isp0: %v", tp.ispA.Addrs("isp0"), tp.ispB.Addrs("isp0"))
	t.Logf("BIRD's routes in the kernel:\n%s%s", tp.b.NS.IP("-4", "route", "show", "proto", "bird"), tp.b.NS.IP("-6", "route", "show", "proto", "bird"))
	t.Logf("ispA's view: %s", tp.fa.vtysh("show bgp summary"))
	t.Fatalf("%s: not by the deadline (%s)", what, time.Until(deadline).Round(time.Second))
}

// birdRoutes is BIRD's routes in the kernel, both families, as text.
func birdRoutes(n *NS) string {
	return n.IP("-4", "route", "show", "table", "all", "proto", "bird") + n.IP("-6", "route", "show", "table", "all", "proto", "bird")
}

// T-BGP-5: the guard drops special-purpose prefixes even when the chain accepts everything. The
// control: with the guard's special-purpose part off, the same prefix arrives.
func TestBGPGuard(t *testing.T) {
	tp := newBirdTopology(t)
	tp.x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	tp.x.Set("/routing/bgp/peer", tp.peers[0], obj{"in-filter": "all"})
	tp.x.Commit()
	tp.established(t, "a4")
	time.Sleep(5 * time.Second)
	if hasRoute(tp.b.NS, ipv4, "main", "10.0.0.0/8", 20006) || hasRoute(tp.b.NS, ipv4, "main", "198.18.0.0/24", 20006) {
		t.Error("the guard let a special-purpose prefix in")
	}
	x := tp.b.Begin()
	x.Set("/routing/bgp/peer", tp.peers[0], obj{"guard-special-purpose": false})
	x.CommitRaw("W-BGP-GUARD")
	eventually(t, 30*time.Second, "10.0.0.0/8 with the guard's special-purpose part off", func() bool {
		return hasRoute(tp.b.NS, ipv4, "main", "10.0.0.0/8", 20006)
	})
}

// T-BGP-9: an unrelated commit changes no session's Since and no kernel route, and a filter-only
// commit changes routes without a session restarting.
func TestBGPUnrelatedCommitDisturbsNothing(t *testing.T) {
	tp := newBirdTopology(t)
	tp.x.Commit()
	tp.established(t, "a4", "a6", "b4", "b6")
	// Established isn't converged: round 4 watched from here, and saw the defaults arrive for the
	// first time (by ispB, then replaced by ispA's) and called that a disturbance. So: the primary's
	// defaults first, then BIRD's routes unchanged for 3 s, and only then the watch.
	for _, f := range both {
		tp.waitDefault(t, f, "wan0", time.Now().Add(30*time.Second), f.name+" default by the primary")
	}
	routesBefore := birdRoutes(tp.b.NS)
	for quiet := time.Now(); time.Since(quiet) < 3*time.Second; time.Sleep(250 * time.Millisecond) {
		if now := birdRoutes(tp.b.NS); now != routesBefore {
			routesBefore, quiet = now, time.Now()
		}
	}
	since := func() map[string]string {
		out := map[string]string{}
		for _, r := range tp.b.Rows("/rest/routing/bgp/session") {
			// The uptime is seconds now, and ticks; the times the session has become Established does not, unless it restarts.
			out[fmt.Sprint(r["name"])] = fmt.Sprint(r["established-transitions"])
		}
		return out
	}
	before := since()
	stop := watchRouting(t, tp.b.NS)
	x := tp.b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/32", "interface": "lo0"})
	rep := x.Commit()
	if rep.Touches("bird") {
		t.Errorf("an address commit touched BIRD: %s", rep)
	}
	time.Sleep(3 * time.Second)
	var changed []string
	for _, ev := range stop() {
		if strings.Contains(ev, "proto bird") {
			changed = append(changed, ev)
		}
	}
	routesAfter := birdRoutes(tp.b.NS)
	if len(changed) > 0 || routesAfter != routesBefore {
		t.Errorf("an address commit disturbed BIRD's routes.\nkernel events (ip monitor, Deleted marks a removal):\n  %s\nbefore:\n%s\nafter:\n%s",
			strings.Join(changed, "\n  "), routesBefore, routesAfter)
	}
	if after := since(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("sessions restarted: %v then %v", before, after)
	}
	// A filter-only change: the primary's local-pref drops below the backup's, so the defaults move,
	// with no session restarting.
	x = tp.b.Begin()
	for _, r := range tp.b.Rows("/rest/routing/filter") {
		if r["chain"] == "from-a" {
			x.Set("/routing/filter", fmt.Sprint(r["id"]), obj{"set-local-pref": 50})
		}
	}
	x.Commit()
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+" default by the backup after the chain changed", func() bool {
			r := tp.b.NS.route(f, "main", "default", 20006)
			return r != nil && fmt.Sprint(r["dev"]) == "wan1"
		})
	}
	if after := since(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a filter change restarted sessions: %v then %v", before, after)
	}
}

// T-BGP-12: a terminal is never learned, so a table with only a terminal announces no default. The
// control: a real default, and it's announced.
func TestBGPTerminalNotLearned(t *testing.T) {
	tp := newBirdTopology(t)
	tp.x.Set("/routing/bgp/peer", tp.peers[2], obj{"default-originate": "if-installed", "in-filter": "from-b"})
	tbl := tp.x.Add("/routing/table", obj{"name": "t1", "terminal": "blackhole"})
	_ = tbl
	tp.x.Commit()
	tp.established(t, "b4")
	// ispA's default is learned into main, so main has a real default: the control. ispB sees one.
	eventually(t, 30*time.Second, "ispB receives a default from the box", func() bool {
		return strings.Contains(tp.fb.vtysh("show bgp ipv4 unicast neighbors 203.0.113.6 routes"), "0.0.0.0/0")
	})
	// Main can't hold a terminal, so the half with only a terminal is the next round's, on a table of
	// its own (GAP). Here: the running config drops terminals on import.
	out := tp.b.Action("/rest/routing/bird/action/show-config", obj{})
	if !strings.Contains(fmt.Sprint(out), "if krt_metric = 4294967295 then reject;") {
		t.Errorf("the kernel import doesn't drop terminals")
	}
}

// The generator's golden files are what BIRD 3.4.0 accepts: bird -p on each, as A-622 checks a
// commit. This is the generator's syntax proved against the real parser, which unit tests can't do.
func TestBIRDParsesGeneratedConfig(t *testing.T) {
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird")
	}
	// run-net-tests.sh copies them beside the binaries, as bird-golden-<name>.
	dir, prefix := os.Getenv("FLINTWALL_BIN"), "bird-golden-"
	if dir == "" || !fileExists(filepath.Join(dir, prefix+"reference.conf")) {
		dir, prefix = "../../internal/bird/conf/testdata", ""
	}
	names, _ := filepath.Glob(filepath.Join(dir, prefix+"*.conf"))
	if len(names) < 4 {
		t.Fatalf("only %d golden files in %s: every one has to be parsed", len(names), dir)
	}
	for _, src := range names {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		// Every golden is a whole config. What the subsystem fills in as it writes the file is
		// filled the same way here: a made router id (A-621) and the secrets.
		text := strings.ReplaceAll(string(data), "{{router-id}}", "192.0.2.254")
		text = regexp.MustCompile(`\{\{secret:[0-9A-Z]+\}\}`).ReplaceAllString(text, "testsecret")
		path := filepath.Join(t.TempDir(), filepath.Base(src))
		os.WriteFile(path, []byte(text), 0o644)
		out, err := exec.Command("/usr/sbin/bird", "-p", "-c", path).CombinedOutput()
		t.Logf("bird -p %s: %v\n%s", filepath.Base(src), err, out)
		// A warning fails too: round 1's "Symbol 'out' overrides existing keyword" was only a warning.
		if err != nil || strings.Contains(string(out), "<WARN>") || strings.Contains(string(out), "<FATAL>") {
			t.Errorf("bird -p %s: %v, and BIRD said:\n%s", filepath.Base(src), err, out)
		}
	}
}

// The probe pack (internal/bird/conf's TestProbePack makes it): each probe has to parse with no
// warning, and each control has to fail, so a pass here means BIRD really read every file. Every
// result is logged, so one run lists all that's wrong.
func TestBIRDProbes(t *testing.T) {
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird")
	}
	dir, prefix := os.Getenv("FLINTWALL_BIN"), "bird-probes-"
	files, _ := filepath.Glob(filepath.Join(dir, prefix+"*.conf"))
	if len(files) == 0 {
		dir, prefix = "testdata/bird-probes", ""
		files, _ = filepath.Glob(filepath.Join(dir, "*.conf"))
	}
	if len(files) < 50 {
		t.Fatalf("only %d probes found", len(files))
	}
	var bad []string
	for _, f := range files {
		name := strings.TrimPrefix(filepath.Base(f), prefix)
		out, err := exec.Command("/usr/sbin/bird", "-p", "-c", f).CombinedOutput()
		failed := err != nil || strings.Contains(string(out), "<WARN>") || strings.Contains(string(out), "<FATAL>")
		control := strings.HasPrefix(name, "control-must-fail-")
		t.Logf("%s: exit %v\n%s", name, err, out)
		if failed != control {
			bad = append(bad, name)
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d of %d probes didn't do what they should (a probe must parse cleanly, a control must fail): %s", len(bad), len(files), strings.Join(bad, ", "))
	}
}

// BIRD started from each golden file exactly as the subsystem starts it (its user, pid file,
// control socket and run directory, in a directory laid out as a box's is), asked show status, and
// stopped. Round 3's network tests all failed at this step with nothing in the parse round to say so.
func TestBIRDStarts(t *testing.T) {
	if !fileExists("/usr/sbin/bird") {
		prereq(t, "GAP: no /usr/sbin/bird")
	}
	if _, err := exec.Command("id", "bird").CombinedOutput(); err != nil {
		prereq(t, "GAP: no bird user")
	}
	dir, prefix := os.Getenv("FLINTWALL_BIN"), "bird-golden-"
	if dir == "" || !fileExists(filepath.Join(dir, prefix+"reference.conf")) {
		dir, prefix = "../../internal/bird/conf/testdata", ""
	}
	names, _ := filepath.Glob(filepath.Join(dir, prefix+"*.conf"))
	for _, src := range names {
		data, _ := os.ReadFile(src)
		text := strings.ReplaceAll(string(data), "{{router-id}}", "192.0.2.254")
		text = regexp.MustCompile(`\{\{secret:[0-9A-Z]+\}\}`).ReplaceAllString(text, "testsecret")
		// As a box's: a directory 0711 under /tmp, the state under root, the run directory beside it.
		box, err := os.MkdirTemp("", "fwbird")
		if err != nil {
			t.Fatal(err)
		}
		os.Chmod(box, 0o711)
		os.Mkdir(filepath.Join(box, "root"), 0o711)
		// The read-only socket the config names has to be somewhere BIRD can make it.
		text = strings.ReplaceAll(text, "/run/flintwall/bird-ro.ctl", filepath.Join(box, "bird-run", "bird-ro.ctl"))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		status, err := birdrecon.StartProbe(ctx, "/usr/sbin/bird", filepath.Join(box, "root", "bird"), filepath.Join(box, "bird-run"), text)
		cancel()
		t.Logf("%s: %v\n%s", filepath.Base(src), err, status)
		if err != nil || !strings.Contains(status, "Daemon is up and running") {
			ls, _ := exec.Command("ls", "-la", box, filepath.Join(box, "bird-run"), filepath.Join(box, "root", "bird")).CombinedOutput()
			t.Errorf("BIRD didn't start from %s: %v\n%s", filepath.Base(src), err, ls)
			if os.Getenv("FLINTWALL_KEEP_ON_FAIL") != "" {
				t.Logf("kept %s", box)
				continue
			}
		}
		os.RemoveAll(box)
	}
}

// With FIXTURES_OUT set, writes BIRD's real replies on a running topology, for A-623's fixtures:
// the first lab round's output replaces internal/bird/ctl/testdata.
func TestBIRDFixtures(t *testing.T) {
	out := os.Getenv("FIXTURES_OUT")
	if out == "" {
		t.Skip("set FIXTURES_OUT to write the fixtures")
	}
	tp := newBirdTopology(t)
	tp.x.Set("/routing/bgp/peer", tp.peers[0], obj{"use-bfd": "yes"})
	tp.x.Commit()
	tp.established(t, "a4", "a6", "b4", "b6")
	time.Sleep(5 * time.Second)
	os.MkdirAll(out, 0o755)
	sock := filepath.Join(tp.b.dir, "bird-run", "bird.ctl")
	for name, cmd := range map[string]string{
		"show-status.txt": "show status", "show-protocols-all.txt": "show protocols all", "show-memory.txt": "show memory",
		"show-route-count.txt": "show route table master4 count", "show-bfd-sessions-all.txt": "show bfd sessions all",
		"show-route-all.txt": "show route for 0.0.0.0/0 all", "show-ospf-neighbors.txt": "show ospf neighbors",
	} {
		// Raw, as the socket has it: the greeting, then the reply, codes and continuations kept.
		raw, err := tp.b.NS.Try("sh", "-c", fmt.Sprintf("printf '%%s\\n' %q | nc -U -w 3 %s", cmd, sock))
		if err != nil {
			t.Errorf("%s: %v %s", cmd, err, raw)
			continue
		}
		os.WriteFile(filepath.Join(out, name), []byte(raw), 0o644)
	}
}

// T-OSPF-1, broadcast on both versions: an adjacency to FRR reaches Full, and its routes arrive at
// OSPF's metric. The control for passive: a passive interface's link sends no hellos (T-OSPF-4).
func TestOSPFAdjacency(t *testing.T) {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "2001:db8:41::2/64", "dev", "n0")
	nb.IP("addr", "add", "198.51.100.129/25", "dev", "n0")
	startFRR(t, nb, map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n network 198.51.100.128/25 area 0\n",
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n",
	})
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.81/28", "interface": "lan1"})
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan0"}})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"lan1"}, "passive": "yes"})
	}
	x.Commit()
	eventually(t, 90*time.Second, "OSPF neighbours full on v2 and v3", func() bool {
		full := 0
		for _, n := range b.Rows("/rest/routing/ospf/neighbor") {
			if n["state"] == "full" {
				full++
			}
		}
		return full >= 2
	})
	eventually(t, 60*time.Second, "198.51.100.128/25 at OSPF's metric", func() bool {
		return hasRoute(b.NS, ipv4, "main", "198.51.100.128/25", 110005)
	})
	hellos := pcapCount(t, nb, "n1", "ip proto 89 or ip6 proto 89")
	time.Sleep(25 * time.Second)
	if n := hellos(); n != 0 {
		t.Errorf("a passive interface sent %d OSPF packets", n)
	}
}
