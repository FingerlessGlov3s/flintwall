//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// M12's leftovers (A-774 to A-778): a core restarted beside running daemons, conntrackd's
// supervision, and config replication's hard cases, each read from the kernel, the daemons' own
// files or the peer, never from the product's say-so alone.

// pidIn reads a pid file and checks the process is alive and of that name.
func pidIn(t *testing.T, file, comm string) int {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil || !strings.Contains(string(stat), "("+comm+")") {
		return 0
	}
	if f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:])); len(f) > 0 && f[0] == "Z" {
		return 0
	}
	return pid
}

func gateOpen(b *Box) (v4, v6 bool) {
	out, _ := b.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
	_, elems, _ := strings.Cut(out, "elements")
	return strings.Contains(elems, "ipv4"), strings.Contains(elems, "ipv6")
}

var haVIPs = [][2]string{{"lan0", "192.0.2.1"}, {"lan0", "fe80::1"}, {"lan0", "2001:db8:1::1"}, {"wan0", "198.51.100.1"}, {"wan0", "fe80::1"}, {"wan0", "2001:db8:2::1"}}

// A core restarted beside the keepalived and conntrackd it left running (A-775). Before, the status
// view was empty, the role standby, and the first poll closed the active box's takeover gate. Now:
// the gate never closes on the active box through the restart, sampled every 100 ms from the stop
// to 10 s after the start, on both families; the status says active and each instance master,
// matching the kernel's VIPs (every one on A, none on B) and the peer's view (B standby, and it
// sees A active); neither daemon was restarted (the same pids); conntrackd counts as up for
// takeover-ready. The control: B's core restarted the same way stays standby with its gate closed
// throughout.
func TestHACoreRestartKeepsRole(t *testing.T) {
	p := newHAPair(t, nil)
	eventually(t, 30*time.Second, "A takeover-ready and both see each other", func() bool {
		st := p.a.Status("/system/ha/status", "")
		return strings.HasPrefix(fmt.Sprint(st["takeover-ready"]), "true") && st["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
	})
	for _, c := range []struct {
		box, peer      *Box
		role, peerRole string
		vrrp           string
		gate           bool
	}{{p.a, p.b, "active", "standby", "master", true}, {p.b, p.a, "standby", "active", "backup", false}} {
		t.Run(c.role, func(t *testing.T) {
			run := filepath.Join(c.box.dir, "ha-run")
			ka, ct := pidIn(t, filepath.Join(run, "keepalived.pid"), "keepalived"), pidIn(t, filepath.Join(run, "conntrackd.pid"), "conntrackd")
			if ka == 0 || ct == 0 {
				t.Fatalf("before the restart: keepalived %d, conntrackd %d", ka, ct)
			}
			stop := make(chan struct{})
			bad := make(chan string, 1)
			go func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if v4, v6 := gateOpen(c.box); v4 != c.gate || v6 != c.gate {
						select {
						case bad <- fmt.Sprintf("the gate at %s: ipv4 %v, ipv6 %v", time.Now().Format("15:04:05.000"), v4, v6):
						default:
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
			c.box.Stop()
			time.Sleep(2 * time.Second)
			c.box.Start()
			time.Sleep(10 * time.Second)
			close(stop)
			select {
			case b := <-bad:
				t.Errorf("through the restart, %s: want %v on both families\n%s", b, c.gate, haLines(c.box.Log()))
			default:
			}
			st := c.box.Status("/system/ha/status", "")
			if st["role"] != c.role {
				t.Errorf("status after the restart: role %v\n%v", st["role"], st)
			}
			// The peer's view comes back as the replicator reconnects: its time is logged.
			t0 := time.Now()
			for st["peer-state"] != "up" || st["peer-role"] != c.peerRole {
				if time.Since(t0) > 30*time.Second {
					t.Errorf("status after the restart: peer %v %v\n%v\n%s", st["peer-state"], st["peer-role"], st, haLines(c.box.Log()))
					break
				}
				time.Sleep(200 * time.Millisecond)
				st = c.box.Status("/system/ha/status", "")
			}
			t.Logf("the peer heard again %s after the 10 s", time.Since(t0).Round(100*time.Millisecond))
			if !strings.Contains(fmt.Sprint(st["keepalived-state"]), "its state read from its dump") || !strings.HasPrefix(fmt.Sprint(st["conntrackd-state"]), "running since") {
				t.Errorf("daemons: %v; %v", st["keepalived-state"], st["conntrackd-state"])
			}
			if ps := p.role(c.peer); ps != c.peerRole {
				t.Errorf("the peer says it's %s", ps)
			}
			for _, r := range c.box.Rows("/rest/system/ha/vrrp") {
				vs := c.box.Status("/system/ha/vrrp", fmt.Sprint(r["name"]))
				if vs["state"] != c.vrrp {
					t.Errorf("instance %v: %v, want %s", r["name"], vs["state"], c.vrrp)
				}
			}
			// The kernel's truth: the active holds every VIP.
			for _, v := range haVIPs {
				if hasVIP(p.a, v[0], v[1]) != true || hasVIP(p.b, v[0], v[1]) {
					t.Errorf("%s on %s: A %v, B %v", v[1], v[0], hasVIP(p.a, v[0], v[1]), hasVIP(p.b, v[0], v[1]))
				}
			}
			if ka2, ct2 := pidIn(t, filepath.Join(run, "keepalived.pid"), "keepalived"), pidIn(t, filepath.Join(run, "conntrackd.pid"), "conntrackd"); ka2 != ka || ct2 != ct {
				t.Errorf("a daemon was restarted: keepalived %d then %d, conntrackd %d then %d", ka, ka2, ct, ct2)
			}
			eventually(t, 20*time.Second, "takeover-ready after the restart", func() bool {
				return strings.Contains(fmt.Sprint(c.box.Status("/system/ha/status", "")["takeover-ready"]), "conntrackd resynced true")
			})
		})
	}
}

// conntrackd's ends are seen, said and paced (A-774). It's killed with SIGABRT, as the unpatched
// library's assertion kills it: status names the signal, says that with no assertion printed the
// signal came from another process (A-1683), and the core starts it again at once. Killed again at
// once, it's held: stopped, the alarm with how it ended and when it may start again. The positive
// control: it's running again after the wait, a new process, and it syncs flows of both families to
// B's external cache, which hadn't them before.
//
// The second kill lands while the core's start is still watching the new conntrackd (its pid file is
// written as it's started, and the start waits for its socket to answer for a second), so it's
// counted as a failed start: "the start failed: conntrackd ended as it started: killed by signal 6".
// That is this test's own SIGABRT, not conntrackd aborting (N-24: the kernel's signal trace on the lab
// showed both SIGABRTs sent by the test binary, SI_USER, and conntrackd printed no assertion). While
// a start is under way, status says "starting since", not "running since" the last run's time (A-1684).
func TestHAConntrackdEndIsSaid(t *testing.T) {
	p := newHAPair(t, nil)
	run := filepath.Join(p.a.dir, "ha-run")
	pidFile := filepath.Join(run, "conntrackd.pid")
	state := func() string { return fmt.Sprint(p.a.Status("/system/ha/status", "")["conntrackd-state"]) }
	// starting checks what status says as soon as a new conntrackd's pid file names it: the start
	// watches it for at least a second after that.
	starting := func(what string, since time.Time) {
		t.Helper()
		st := state()
		if !strings.HasPrefix(st, "starting since ") || strings.HasPrefix(st, "running since") {
			t.Errorf("%s, while its start is under way: %s", what, st)
			return
		}
		at, err := time.Parse(time.RFC3339, strings.TrimSuffix(strings.Fields(st)[2], ","))
		if err != nil || at.Before(since.Add(-time.Second).Truncate(time.Second)) {
			t.Errorf("%s: starting since %v, but it was started after %s: %s", what, at, since.UTC().Format(time.RFC3339), st)
		}
	}
	first := pidIn(t, pidFile, "conntrackd")
	if first == 0 {
		t.Fatal("conntrackd isn't running on A")
	}
	if st := state(); !strings.HasPrefix(st, "running since") || strings.Contains(st, "failures") {
		t.Fatalf("before any end: %s", st)
	}
	killed := time.Now()
	syscall.Kill(first, syscall.SIGABRT)
	var second int
	eventually(t, 20*time.Second, "conntrackd started again after its first end", func() bool {
		second = pidIn(t, pidFile, "conntrackd")
		return second != 0 && second != first
	})
	starting("the first restart", killed)
	st := state()
	if !strings.Contains(st, "killed by signal 6") || !strings.Contains(st, "another process") || strings.Contains(st, "Assertion failed") {
		t.Errorf("after the first end: %s", st)
	}
	syscall.Kill(second, syscall.SIGABRT)
	held := false
	for t0 := time.Now(); time.Since(t0) < 10*time.Second && !held; time.Sleep(100 * time.Millisecond) {
		st = fmt.Sprint(p.a.Status("/system/ha/status", "")["conntrackd-state"])
		held = strings.HasPrefix(st, "stopped") && strings.Contains(st, "not started again before") && strings.Contains(st, "2 failures")
	}
	if !held {
		t.Fatalf("not held after its second end: %s\nconntrackd now %d\n%s", st, pidIn(t, pidFile, "conntrackd"), haLines(p.a.Log()))
	}
	// The second kill hit the start: a failed start, said with the signal and where it came from.
	if !strings.Contains(st, "the start failed: conntrackd ended as it started: killed by signal 6") || !strings.Contains(st, "another process") || strings.Contains(st, "Assertion failed") {
		t.Errorf("held, the last failure: %s", st)
	}
	if !p.a.hasAlarm("ha-conntrackd-not-running") {
		t.Errorf("no alarm while it's held: %v", p.a.alarms())
	}
	// Held, not restarted at each reconcile (every 2 s here): no conntrackd for 6 s.
	time.Sleep(6 * time.Second)
	if pid := pidIn(t, pidFile, "conntrackd"); pid != 0 {
		t.Errorf("conntrackd %d was started within its wait", pid)
	}
	waited := time.Now()
	var third int
	eventually(t, 30*time.Second, "running again after the wait", func() bool {
		third = pidIn(t, pidFile, "conntrackd")
		return third != 0 && third != second
	})
	starting("the start after the wait", waited)
	eventually(t, 15*time.Second, "running, since the start after the wait, one restart counted", func() bool {
		st = state()
		if !strings.HasPrefix(st, "running since ") || !strings.Contains(st, ", 1 restarts since the core started") {
			return false
		}
		at, err := time.Parse(time.RFC3339, strings.TrimSuffix(strings.Fields(st)[2], ","))
		return err == nil && !at.Before(waited.Truncate(time.Second))
	})
	t.Logf("A's conntrackd-state: %s", st)
	if pid := pidIn(t, pidFile, "conntrackd"); pid != third {
		t.Fatalf("conntrackd %d after the start, not %d", pid, third)
	}
	// The restarted conntrackd syncs: a TCP flow of each family through A reaches B's external
	// cache, which hadn't it before (the control: the cache is read before the flows start).
	bconf := filepath.Join(p.b.dir, "root", "ha", "conntrackd.conf")
	external := func() string { out, _ := p.b.NS.Try("conntrackd", "-C", bconf, "-e"); return out }
	ports := map[string]int{"ipv4": 7101, "ipv6": 7102}
	before := external()
	for _, f := range fams {
		if strings.Contains(before, fmt.Sprintf("dport=%d ", ports[f.name])) {
			t.Fatalf("B's external cache has port %d before its flow:\n%s", ports[f.name], before)
		}
	}
	for _, f := range fams {
		lines := longFlow(t, p, f, f.pick("198.51.100.10", "2001:db8:2::10"), ports[f.name])
		eventually(t, 10*time.Second, f.name+" flow starts", func() bool { return lines() >= 2 })
	}
	for _, f := range fams {
		want := []string{fmt.Sprintf("dport=%d ", ports[f.name]), f.pick("dst=198.51.100.10 ", "dst=2001:db8:2::10 ")}
		eventually(t, 15*time.Second, f.name+" flow in B's external cache", func() bool {
			for _, l := range strings.Split(external(), "\n") {
				if strings.Contains(l, want[0]) && strings.Contains(l, want[1]) && strings.Contains(l, "ESTABLISHED") {
					return true
				}
			}
			return false
		})
	}
}

// Config replication's hard cases over the sync link, on an IPv4 and an IPv6 link (A-778). A shared
// commit the secondary can't apply (a source NAT to B's own address, E-HA-5 on B and not on A, in one
// commit with a zone) applies nothing of it on B: no zone, no NAT row, nothing in B's ruleset; B
// says sync-blocked with E-HA-5, and so does A, with its alarm. Fixed on A, the next tree applies
// whole. A stale secondary, its core stopped through two shared commits, catches up with both when
// it's back, read from its kernel's ruleset on both families. The positive control for each: the
// same change made valid arrives.
func TestHAReplicationHardCases(t *testing.T) {
	for _, link := range []string{"ipv4-link", "ipv6-link"} {
		t.Run(link, func(t *testing.T) {
			p := newHAPairOn(t, nil, link == "ipv6-link")
			eventually(t, 20*time.Second, "each sees the other", func() bool {
				return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
			})
			inSync := func() bool {
				st := p.a.Status("/system/ha/status", "")
				return st["config-in-sync"] == "true" && st["replication-lag"] == "0 commits"
			}
			eventually(t, 30*time.Second, "in sync before", inSync)
			hasZone := func(b *Box, name string) bool {
				for _, r := range b.Rows("/rest/firewall/zone") {
					if r["name"] == name {
						return true
					}
				}
				return false
			}
			// Rejected on B: B's own WAN address as a source NAT target, beside a zone.
			x := p.a.Begin()
			x.Add("/firewall/zone", obj{"name": "PARTIAL", "interfaces": []string{"part0"}})
			natID := x.Add("/firewall/nat", obj{"name": "to-b4", "family": "ipv4", "action": "source-nat", "out-interface": "wan0", "to-addresses": "198.51.100.3"})
			applied(t, x.commitAcked())
			eventually(t, 30*time.Second, "B and A say sync-blocked, with E-HA-5", func() bool {
				return strings.Contains(fmt.Sprint(p.b.Status("/system/ha/status", "")["sync-blocked"]), "E-HA-5") &&
					strings.Contains(fmt.Sprint(p.a.Status("/system/ha/status", "")["sync-blocked"]), "E-HA-5")
			})
			eventually(t, 10*time.Second, "A's ha-sync-blocked alarm", func() bool { return p.a.hasAlarm("ha-sync-blocked") })
			if st := p.a.Status("/system/ha/status", ""); st["config-in-sync"] != "false" {
				t.Errorf("A says config-in-sync %v while B is blocked", st["config-in-sync"])
			}
			// Nothing of it on B: not the zone beside the bad row, not the row, not in the kernel.
			if hasZone(p.b, "PARTIAL") {
				t.Error("B has the zone from the commit it refused: a partial apply")
			}
			if out, _ := p.b.NS.Try("nft", "list", "ruleset"); strings.Contains(out, "198.51.100.3") && strings.Contains(out, "snat") {
				t.Errorf("B's ruleset has the refused NAT:\n%s", out)
			}
			// The fix on A: the row removed. The tree applies whole, the zone with it.
			x = p.a.Begin()
			x.Del("/firewall/nat", natID)
			applied(t, x.commitAcked())
			eventually(t, 30*time.Second, "B has the zone, and both are in sync", func() bool { return hasZone(p.b, "PARTIAL") && inSync() })
			if s := fmt.Sprint(p.b.Status("/system/ha/status", "")["sync-blocked"]); s != "" {
				t.Errorf("B still says sync-blocked: %s", s)
			}
			// Stale: B's core stopped through two shared commits, one per family.
			p.b.Stop()
			for i, a := range []string{"198.51.100.77", "2001:db8:2::77"} {
				x = p.a.Begin()
				x.Add("/firewall/rule", obj{"name": fmt.Sprintf("stale%d", i), "from": "LAN", "to": "WAN", "action": "drop", "dst-address": []string{a}})
				applied(t, x.commitAcked())
			}
			if out, _ := p.b.NS.Try("nft", "list", "ruleset"); strings.Contains(out, "198.51.100.77") || strings.Contains(out, "2001:db8:2::77") {
				t.Fatal("B's ruleset had the rules before its core came back: the test can't tell")
			}
			p.b.Start()
			eventually(t, 40*time.Second, "B caught up, both families in its ruleset", func() bool {
				out, _ := p.b.NS.Try("nft", "list", "ruleset")
				return strings.Contains(out, "198.51.100.77") && strings.Contains(out, "2001:db8:2::77") && inSync()
			})
			if st := p.b.Status("/system/ha/status", ""); st["replication-lag"] != "0 commits" || st["config-sequence"] != p.a.Status("/system/ha/status", "")["config-sequence"] {
				t.Errorf("B after catching up: lag %v, sequence %v, A's %v", st["replication-lag"], st["config-sequence"], p.a.Status("/system/ha/status", "")["config-sequence"])
			}
		})
	}
}

// threadPolicies reads every thread of a process from the kernel's own /proc/<pid>/task/<tid>/stat
// (fields 40 and 41: the realtime priority and the policy, 1 is fifo and 2 is rr), not from the
// product's say-so.
func threadPolicies(t *testing.T, pid int) (policies, prios []int) {
	t.Helper()
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		t.Fatalf("threads of %d: %v", pid, err)
	}
	for _, e := range ents {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/stat", pid, e.Name()))
		if err != nil {
			continue
		}
		f := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
		if len(f) < 39 {
			t.Fatalf("short stat for thread %s: %q", e.Name(), data)
		}
		pr, _ := strconv.Atoi(f[37])
		po, _ := strconv.Atoi(f[38])
		policies, prios = append(policies, po), append(prios, pr)
	}
	return
}

// HA-SCHED-1: conntrackd's scheduler settings take effect on musl, where conntrackd's own
// sched_setscheduler does not exist. The core sets the policy on every thread with sched_setattr and
// reads it back; the test reads the kernel's own value for each thread, on a pair with its sync link on
// IPv4 and on IPv6. The default is rr 99 (policy 2), a changed setting (fifo 10, policy 1) restarts
// conntrackd with the new one, so the first reading can't be the default by accident, and a priority
// the kernel refuses (0) says so in status and leaves the default policy (0), which proves the status
// text follows the kernel. conntrackd's own "scheduler configuration failed" line stays in its output:
// with no Scheduler block it still calls sched_setscheduler for the default policy, which musl refuses,
// and it carries on, so the line is logged and not asserted away.
func TestHAConntrackdScheduler(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		name := "IPv4"
		if v6 {
			name = "IPv6"
		}
		t.Run(name, func(t *testing.T) {
			p := newHAPairOn(t, nil, v6)
			run := filepath.Join(p.a.dir, "ha-run")
			pidFile := filepath.Join(run, "conntrackd.pid")
			state := func() string { return fmt.Sprint(p.a.Status("/system/ha/status", "")["conntrackd-state"]) }
			check := func(what string, wantPolicy, wantPrio int, say string) {
				t.Helper()
				var pid int
				eventually(t, 30*time.Second, what+": conntrackd up with "+say+" in its state", func() bool {
					pid = pidIn(t, pidFile, "conntrackd")
					return pid != 0 && strings.HasPrefix(state(), "running since") && strings.Contains(state(), say)
				})
				pol, pri := threadPolicies(t, pid)
				if len(pol) == 0 {
					t.Fatalf("%s: no threads read", what)
				}
				for i := range pol {
					if pol[i] != wantPolicy || pri[i] != wantPrio {
						t.Errorf("%s: thread %d has policy %d priority %d, want %d and %d", what, i, pol[i], pri[i], wantPolicy, wantPrio)
					}
				}
				t.Logf("%s: %d threads, policy %v priority %v; state: %s", what, len(pol), pol, pri, state())
			}
			check("the default", 2, 99, "scheduling policy rr 99")
			cf, err := os.ReadFile(filepath.Join(p.a.dir, "root", "ha", "conntrackd.conf"))
			if err != nil || !strings.Contains(string(cf), "# scheduler rr 99") || strings.Contains(string(cf), "Scheduler {") {
				t.Errorf("the generated conntrackd.conf (%v) should carry the comment and no Scheduler block:\n%s", err, cf)
			}
			set := func(f obj) {
				x := p.a.Begin()
				x.Set("/system/ha/sync", "", f)
				applied(t, x.commitAcked())
			}
			set(obj{"scheduler": "fifo", "scheduler-priority": 10})
			check("fifo 10", 1, 10, "scheduling policy fifo 10")
			set(obj{"scheduler-priority": 0})
			check("priority 0, which the kernel refuses", 0, 0, "isn't applied")
		})
	}
}
