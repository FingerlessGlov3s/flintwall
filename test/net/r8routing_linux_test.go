//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
)

// Routing fixes.

// r8ProtoSince is BIRD's show protocols as name -> "protocol since", for the protocols of one kind (Direct, RPKI, BGP).
// The since is the whole time text BIRD prints, which changes when the protocol is started again.
func r8ProtoSince(birdc func(string) string, kind string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(birdc("show protocols"), "\n") {
		f := strings.Fields(birdCode.ReplaceAllString(ln, ""))
		if len(f) >= 6 && f[1] == kind {
			out[f[0]] = f[3] + " " + f[4] + " " + f[5]
		}
	}
	return out
}

func roaLines(birdc func(string) string, fam int) int {
	return strings.Count(birdc(fmt.Sprintf("show route table fw_roa%d", fam)), " AS")
}

// TestP8FilterApplyLeavesDirectAndRPKI: BIRD 3.4.0 answers every reload of the filters with "<name>: reload
// failed" for the direct protocol and each RPKI cache, which have no import table and no reload hook. A commit that
// changes only filters must restart neither: the connected routes would leave BIRD's tables and the ROAs would be
// dropped and fetched again. Step one: peers with import tables (a reload works), an in chain that rejects everything;
// the neighbour's routes leave the kernel (positive control: they were there), and the start times of the direct
// protocol, both caches and both sessions are the same after, the ROA tables hold the same, and the neighbour still has
// the box's connected prefix from the same session. Step two: peers with no import table and a neighbour offering no
// route refresh, where the reload cannot work and the peers are restarted: the routes come back only because
// they were, and the direct protocol and the caches still keep their start times. IPv4 and IPv6 throughout.
func TestP8FilterApplyLeavesDirectAndRPKI(t *testing.T) {
	l := newNbLab(t)
	const n4, n6 = "198.18.70.0/24", "2001:db8:700::/48"
	const c4, c6 = "198.18.8.0/24", "2001:db8:88::/64"
	srv := startRTR(t, l.isp, "[::]:323")
	srv.roas = []rtrROA{{n4, 24, 64500}, {c4, 24, 64998}, {n6, 48, 64500}, {c6, 64, 64998}}
	l.nbConf(`protocol static s4 { ipv4; route ` + n4 + ` blackhole; }
protocol static s6 { ipv6; route ` + n6 + ` blackhole; }
protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export where source = RTS_STATIC; }; }`)
	x := l.b.Begin()
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	x.Add("/interface/loopback", obj{"name": "lo8"})
	x.Add("/ip/address", obj{"address": "198.18.8.1/24", "interface": "lo8"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:88::1/64", "interface": "lo8"})
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"network": []string{c4}})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"network": []string{c6}})
	x.Set("/routing/bgp/template", l.tmpl, obj{"network-require-route": true})
	x.Add("/routing/rpki", obj{"name": "cache4", "remote": bfdFar4})
	x.Add("/routing/rpki", obj{"name": "cache6", "remote": bfdFar6})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the setup was not applied: %s", r)
	}
	e := l.env()
	kernel := func(f family, p string) bool {
		out, _ := l.b.NS.Try("ip", f.flag, "route", "show", "proto", "bird", p)
		return strings.Contains(out, p)
	}
	nbHas := func(p string) bool { return strings.Contains(l.nbc("show route "+p), "AS64512") }
	prefix := map[string]string{"ipv4": n4, "ipv6": n6}
	conn := map[string]string{"ipv4": c4, "ipv6": c6}
	ready := func() bool {
		for _, f := range both {
			if !kernel(f, prefix[f.name]) || !nbHas(conn[f.name]) {
				return false
			}
		}
		rp := r8ProtoSince(l.birdc, "RPKI")
		return len(rp) == 2 && roaLines(l.birdc, 4) >= 2 && roaLines(l.birdc, 6) >= 2
	}
	if !poll(120*time.Second, ready) {
		t.Fatalf("the lab did not come up: kernel %v %v, neighbour has %v %v, caches %d, roa lines %d %d\n%s\n%s\n%s", kernel(both[0], n4), kernel(both[1], n6), nbHas(c4), nbHas(c6),
			len(r8ProtoSince(l.birdc, "RPKI")), roaLines(l.birdc, 4), roaLines(l.birdc, 6), l.birdc("show protocols"), l.birdc("show route table fw_roa6"), l.nbc("show protocols"))
	}
	// The premise: this is the reply the core has to read.
	reply := l.birdc("reload filters all")
	t.Logf("BIRD's answer to reload filters all:\n%s", reply)
	if !strings.Contains(reply, "direct_main: reload failed") {
		t.Errorf("the premise does not hold on this BIRD: no direct_main reload failed line:\n%s", reply)
	}
	snap := func() map[string]map[string]string {
		return map[string]map[string]string{"Direct": r8ProtoSince(l.birdc, "Direct"), "RPKI": r8ProtoSince(l.birdc, "RPKI"), "BGP": r8ProtoSince(l.birdc, "BGP")}
	}
	same := func(step string, before, after map[string]map[string]string, kinds ...string) {
		t.Helper()
		for _, k := range kinds {
			if len(before[k]) == 0 {
				t.Fatalf("%s: no %s protocol to compare:\n%s", step, k, l.birdc("show protocols"))
			}
			for n, s := range before[k] {
				if after[k][n] != s {
					t.Errorf("%s: %s protocol %s was started again: since %q, now %q", step, k, n, s, after[k][n])
				}
			}
		}
	}
	roa4, roa6 := roaLines(l.birdc, 4), roaLines(l.birdc, 6)

	// Step one: a reload that works.
	before := snap()
	if len(before["Direct"]) != 1 || len(before["BGP"]) != 2 {
		t.Fatalf("expected one direct protocol and two sessions:\n%s", l.birdc("show protocols"))
	}
	nbBefore := r8ProtoSince(l.nbc, "BGP")
	x = l.b.Begin()
	for _, id := range l.peers {
		x.Set("/routing/bgp/peer", id, obj{"in-filter": "none"})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the in chain was not applied: %s", r)
	}
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return !kernel(f, prefix[f.name]) }) {
			t.Errorf("%s: %s is still in the kernel after the in chain rejects everything", f.name, prefix[f.name])
		}
	}
	after := snap()
	same("step one", before, after, "Direct", "RPKI", "BGP")
	if a4, a6 := roaLines(l.birdc, 4), roaLines(l.birdc, 6); a4 != roa4 || a6 != roa6 {
		t.Errorf("step one: the ROA tables hold %d and %d lines, were %d and %d", a4, a6, roa4, roa6)
	}
	for _, f := range both {
		if !nbHas(conn[f.name]) {
			t.Errorf("step one: %s: the neighbour lost the box's connected %s", f.name, conn[f.name])
		}
	}
	for n, s := range nbBefore {
		if got := r8ProtoSince(l.nbc, "BGP")[n]; got != s {
			t.Errorf("step one: the neighbour's session %s was started again: %q, now %q", n, s, got)
		}
	}

	// Step two: a reload that cannot work. The neighbour offers no route refresh and the peers keep no import table.
	l.nbConf(`protocol static s4 { ipv4; route ` + n4 + ` blackhole; }
protocol static s6 { ipv6; route ` + n6 + ` blackhole; }
protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; enable route refresh off; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; enable route refresh off; ipv6 { import all; export where source = RTS_STATIC; }; }`)
	x = l.b.Begin()
	x.Set("/routing/bgp/template", l.tmpl, obj{"import-table": false})
	for _, id := range l.peers {
		x.Set("/routing/bgp/peer", id, obj{"in-filter": "none"})
	}
	x.Commit()
	if !poll(120*time.Second, func() bool { return protoState(e, both[0]) == "up" && protoState(e, both[1]) == "up" }) {
		t.Fatalf("the sessions did not come back")
	}
	time.Sleep(5 * time.Second)
	before = snap()
	x = l.b.Begin()
	for _, id := range l.peers {
		x.Set("/routing/bgp/peer", id, obj{"in-filter": "all"})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the second in chain was not applied: %s", r)
	}
	for _, f := range both {
		if !poll(90*time.Second, func() bool { return kernel(f, prefix[f.name]) }) {
			t.Errorf("step two: %s: %s did not come back after the in chain accepts everything", f.name, prefix[f.name])
		}
	}
	after = snap()
	same("step two", before, after, "Direct", "RPKI")
	for n, s := range before["BGP"] {
		if after["BGP"][n] == s {
			t.Errorf("step two: session %s (no import table, no route refresh) was not restarted for the new in chain: since %q", n, s)
		}
	}
	if a4, a6 := roaLines(l.birdc, 4), roaLines(l.birdc, 6); a4 != roa4 || a6 != roa6 {
		t.Errorf("step two: the ROA tables hold %d and %d lines, were %d and %d", a4, a6, roa4, roa6)
	}
}

// TestP8BGPRefreshActions: a session's refresh-in and resend-out are `reload bgp in` and `reload bgp out`
// on BIRD 3.4.0, and answer; the commands they sent before are syntax errors there (the control), and an RPKI cache
// has no reload action any more.
func TestP8BGPRefreshActions(t *testing.T) {
	l := newNbLab(t)
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }`)
	e := l.env()
	if !poll(120*time.Second, func() bool { return protoState(e, both[0]) == "up" && protoState(e, both[1]) == "up" }) {
		t.Fatalf("the sessions did not come up")
	}
	for _, f := range both {
		name := e.protoName(f)
		if name == "" {
			t.Fatalf("%s: no protocol for the peer", f.name)
		}
		for _, old := range []string{`reload in "` + name + `"`, `reload out "` + name + `"`} {
			if got := l.birdc(old); !strings.Contains(strings.ToLower(got), "syntax error") {
				t.Errorf("control: %s: BIRD answers %q with %q, not a syntax error, so the old commands may have worked", f.name, old, got)
			}
		}
		peer := f.pick("a4", "a6")
		for _, a := range []struct{ action, cmd string }{{"refresh-in", `reload bgp in "` + name + `"`}, {"resend-out", `reload bgp out "` + name + `"`}} {
			code, out := l.b.runAction("/rest/routing/bgp/session/"+peer+"/action/"+a.action, obj{})
			if code != 200 {
				t.Errorf("%s: %s: %d %v", f.name, a.action, code, out)
				continue
			}
			if out["command"] != a.cmd {
				t.Errorf("%s: %s sent %v, want %s", f.name, a.action, out["command"], a.cmd)
			}
			if r := fmt.Sprint(out["reply"]); strings.Contains(strings.ToLower(r), "syntax error") || !strings.Contains(r, "eload") {
				t.Errorf("%s: %s: BIRD's reply %s", f.name, a.action, r)
			}
		}
		if st := protoState(e, f); st != "up" {
			t.Errorf("%s: the session is %q after the actions, they should not reset it", f.name, st)
		}
	}
}

// TestP8BIRDTimeCarriesTheOffset: the time layout the config gives BIRD for a protocol's since and the last
// reboot names an instant when read by a process whose zone is not BIRD's. A BIRD run with TZ set to a zone five and a
// half hours from this process's has its last reboot read within a minute of now; the control is the old `iso long`
// text from the same BIRD, which reads that far off. The core's own offset is whatever the lab's is.
func TestP8BIRDTimeCarriesTheOffset(t *testing.T) {
	requireBIRDOnly(t)
	if _, err := os.Stat("/usr/share/zoneinfo/Asia/Kolkata"); err != nil {
		prereq(t, "GAP: no zone database for Asia/Kolkata")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	read := func(format string) (string, time.Time, bool) {
		conf := filepath.Join(dir, "t.conf")
		sock := filepath.Join(dir, "t.ctl")
		text := fmt.Sprintf("router id 192.0.2.1;\ntimeformat base %s;\nprotocol device {}\n", format)
		if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/usr/sbin/bird", "-f", "-c", conf, "-s", sock, "-P", filepath.Join(dir, "t.pid"))
		cmd.Env = append(os.Environ(), "TZ=Asia/Kolkata")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait(); os.Remove(sock) }()
		var raw string
		poll(10*time.Second, func() bool {
			c := ctl.Socket{Path: sock}
			rep, err := c.Do(t.Context(), "show status")
			if err != nil {
				return false
			}
			raw = ctl.ParseStatus(rep).LastReboot
			return raw != ctl.Unknown && raw != ""
		})
		ts, ok := ctl.ParseTime(raw)
		return raw, ts, ok
	}
	raw, ts, ok := read(fmt.Sprintf("%q", conf.TimeLayout))
	if !ok || !regexp.MustCompile(`[+-]\d{4}$`).MatchString(raw) {
		t.Fatalf("BIRD printed %q, which has no offset or does not parse", raw)
	}
	if d := time.Since(ts); d < -time.Minute || d > time.Minute {
		t.Errorf("last reboot %q read as %v, %v from now", raw, ts, d)
	}
	// The control: BIRD's own long ISO form, with no offset, read in this process's zone.
	craw, cts, cok := read("iso long")
	if !cok {
		t.Fatalf("the control's %q did not parse", craw)
	}
	if _, off := time.Now().Zone(); off != 5*3600+1800 {
		if d := time.Since(cts); d > -time.Minute && d < time.Minute {
			t.Errorf("control: the text with no offset (%q) reads right in a different zone, so the test cannot tell the two apart", craw)
		}
	}
}

// TestP8OSPFBFDSecondInterface: the in-place bfd change was shown safe for turning bfd off, and BIRD 3.4.0
// aborted in ten of ten runs when an interface gained a BFD request with the instance up. So a commit that gives
// another interface of an instance bfd (alone, or as another loses it) restarts the daemon and BIRD never aborts, and
// a commit that only takes bfd away is still made inside the configure (the control: the same process). OSPFv2 and
// OSPFv3 are both in each run, the neighbour asks for BFD on the first interface from the start, and the kernel's log
// and the core's are read for an abort. FW_BFD_RUNS repeats the whole sequence on a fresh lab (default 1).
func TestP8OSPFBFDSecondInterface(t *testing.T) {
	runs := 1
	if v := os.Getenv("FW_BFD_RUNS"); v != "" {
		fmt.Sscan(v, &runs)
	}
	for i := 1; i <= runs; i++ {
		t.Run(fmt.Sprintf("run%d", i), p8BFDSecondRun)
	}
}

func p8BFDSecondRun(t *testing.T) {
	e := newOSPFLabWith(t, map[string]string{"bfdd": "bfd\n", "ospfd+": "interface n0\n ip ospf bfd\n", "ospf6d+": "interface n0\n ipv6 ospf6 bfd\n"})
	if !e.up(t, 150*time.Second) {
		t.Fatal("no adjacency to start with")
	}
	bx := e.b.Begin()
	bx.Add("/routing/bfd", obj{"name": "o", "scope": "interface", "interfaces": []string{"lan0", "lan1"}})
	bx.Commit()
	bpid := func() string {
		raw, _ := os.ReadFile(filepath.Join(e.b.dir, "bird-run", "bird.pid"))
		return strings.TrimSpace(string(raw))
	}
	sessions := func() string { return e.birdc("show bfd sessions") }
	set := func(first, second any) *Report {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/interface", e.ifc[v], obj{"use-bfd": first})
			x.Set("/routing/ospf/interface", e.passive[v], obj{"use-bfd": second})
		}
		return x.commitAcked()
	}
	// What the logs held of BIRD ending on a signal before the run is not this run's: only new lines count.
	signals := func() int {
		kern, _ := exec.Command("dmesg").CombinedOutput()
		n := 0
		for _, ln := range strings.Split(string(kern)+"\n"+e.b.Log(), "\n") {
			low := strings.ToLower(ln)
			if strings.Contains(low, "bird") && (strings.Contains(low, "signal 6") || strings.Contains(low, "sigabrt") || strings.Contains(low, "aborted") || strings.Contains(low, "segfault") || strings.Contains(low, "segmentation")) {
				n++
			}
		}
		return n
	}
	was := signals()
	aborted := func(step string) {
		t.Helper()
		if n := signals(); n != was {
			t.Errorf("%s: %d new lines in the kernel's or the core's log about BIRD ending on a signal", step, n-was)
			was = n
		}
	}
	waitUp := func(step string) {
		t.Helper()
		if !e.up(t, 150*time.Second) {
			t.Errorf("%s: no full adjacency afterwards", step)
		}
	}
	// 1: bfd on the first interface alone, no session yet (an instance with none: shut down first, as before).
	if r := set(true, nil); r.Status != "applied" {
		t.Fatalf("bfd on the first: %s\n%s", r.Status, r)
	}
	if !poll(60*time.Second, func() bool { return frrBFDOfBox(e, "2") == "up" && strings.Count(sessions(), "Up") >= 2 }) {
		t.Fatalf("the first interface's BFD sessions did not come up: %s\n%s", frrBFDOfBox(e, "2"), sessions())
	}
	waitUp("first")
	// 2: the second interface gains bfd, with the first's sessions up: the daemon restarts, with no abort.
	pid := bpid()
	r := set(true, true)
	if r.Status != "applied" {
		t.Fatalf("bfd on for the second: %s\n%s\n%s", r.Status, r, e.b.Log())
	}
	if !strings.Contains(r.String(), "restarts the routing daemon") {
		t.Errorf("the plan for a second interface gaining bfd does not say it restarts the daemon:\n%s", r)
	}
	if bpid() == pid {
		t.Errorf("the second interface gained bfd and BIRD is the same process (%s): it was made inside the configure", pid)
	}
	aborted("second on")
	waitUp("second on")
	if !poll(60*time.Second, func() bool { return frrBFDOfBox(e, "2") == "up" && strings.Count(sessions(), "Up") >= 2 }) {
		t.Errorf("second on: the first interface's BFD sessions are not back: %s\n%s", frrBFDOfBox(e, "2"), sessions())
	}
	// 3: the control: the second loses bfd and the first keeps it: inside the configure, the same process, the
	// first's sessions stay.
	pid = bpid()
	if r := set(true, nil); r.Status != "applied" {
		t.Fatalf("bfd off for the second: %s\n%s", r.Status, r)
	}
	if bpid() != pid {
		t.Errorf("control: only bfd taken away, and BIRD is a different process (%s, was %s)", bpid(), pid)
	}
	aborted("second off")
	waitUp("second off")
	if frrBFDOfBox(e, "2") != "up" {
		t.Errorf("control: the first interface's session is %q after the second lost bfd", frrBFDOfBox(e, "2"))
	}
	// 4: one off and one on in the same commit: the daemon restarts, with no abort.
	pid = bpid()
	if r := set(nil, true); r.Status != "applied" {
		t.Fatalf("one off and one on: %s\n%s", r.Status, r)
	}
	if bpid() == pid {
		t.Errorf("one interface lost bfd and another gained it in one commit, and BIRD is the same process (%s)", pid)
	}
	aborted("one off, one on")
	waitUp("one off, one on")
}
