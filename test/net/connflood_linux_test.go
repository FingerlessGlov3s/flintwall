//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestConnLogFloodOrder is RUST-1's measurement: the throughput
// suite's `connflood mangle` case on one VM. The box's core and connection log helper run on
// CONNFLOOD_CPUS (0-3, as the lab's 4-vCPU router), and receive packet steering puts the box's
// receiving on those CPUs too, as a NIC's interrupts would; the flood and the client's and server's
// receiving run on CONNFLOOD_PEER_CPUS (4-5), as the lab's other VMs. The rule, the mangle row and the
// masquerade log each new connection, four messages; the server answers every SYN, the client's
// kernel resets it, and the box holds each closed connection 10 s, filling the masquerade's ports
// toward the one server as the lab's flood does.
//
// Runs go in CONNFLOOD_ORDER, words <family>@<rate> (default the lab's order, IPv4 then IPv6 at
// 50,000 and 75,000 a second, then the reverse), CONNFLOOD_SECS each (10), and each says what the log
// lost in its time (`lost-log-messages`, the group's sequence gaps, and the helper's other counters),
// the helper's CPU by thread, the core's, and the box's CPUs' softirq. A measurement, run only with
// FLINTWALL_CONNFLOOD=1, with flood (test/lab/throughput/flood.c) beside the tests. What can fail: a
// run whose flood sent nothing, or that made no records.
func TestConnLogFloodOrder(t *testing.T) {
	if os.Getenv("FLINTWALL_CONNFLOOD") == "" {
		t.Skip("a measurement: FLINTWALL_CONNFLOOD=1 runs it")
	}
	flood := filepath.Join(os.Getenv("FLINTWALL_BIN"), "flood")
	if _, err := os.Stat(flood); err != nil {
		t.Skip("no flood beside the tests: build test/lab/throughput/flood.c")
	}
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	cpus := env("CONNFLOOD_CPUS", "0-3")
	peer := env("CONNFLOOD_PEER_CPUS", "4-5")
	secs, _ := strconv.Atoi(env("CONNFLOOD_SECS", "10"))
	order := strings.Fields(env("CONNFLOOD_ORDER", "4@50000 4@75000 6@50000 6@75000 6@50000 6@75000 4@50000 4@75000"))

	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{5201}, nil)
	// The many clients behind the client, as the lab's peer.sh: every address local, so the client's
	// kernel resets each SYN-ACK
	lan.ns.IP("route", "add", "local", "203.0.113.0/24", "dev", "lo")
	lan.ns.IP("-6", "route", "add", "local", "2001:db8:c::/64", "dev", "lo")
	// Receive packet steering: the box's receiving on its CPUs, the peers' on theirs
	rps := func(n *NS, dev, list string) {
		mask := 0
		for _, r := range strings.Split(list, ",") {
			lo, hi, ok := strings.Cut(r, "-")
			a, _ := strconv.Atoi(lo)
			z := a
			if ok {
				z, _ = strconv.Atoi(hi)
			}
			for c := a; c <= z; c++ {
				mask |= 1 << c
			}
		}
		n.Run("sh", "-c", fmt.Sprintf("echo %x >/sys/class/net/%s/queues/rx-0/rps_cpus", mask, dev))
	}
	rps(b.NS, "lan0", cpus)
	rps(b.NS, "wan0", cpus)
	rps(lan.ns, "e0", peer)
	rps(wan.ns, "e0", peer)
	b.Start()
	pin := func(pid int) {
		if out, err := exec.Command("taskset", "-a", "-p", "-c", cpus, strconv.Itoa(pid)).CombinedOutput(); err != nil {
			t.Fatalf("taskset: %v\n%s", err, out)
		}
	}
	pin(b.cmd.Process.Pid)
	// As the lab's cases: the closing connections never fill the table
	run(t, "sysctl", "-qw", "net.netfilter.nf_conntrack_max=4000000")
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "drop"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"5201"}, "name": "lan-iperf"})
	x.Add("/firewall/mangle", obj{"name": "mark-iperf", "chain": "forward", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"tcp"}, "dst-port": []string{"5201"}})
	x.Add("/firewall/nat", obj{"name": "masq", "action": "masquerade", "family": "both", "out-interface": "wan0"})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{lan.addr4}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:c::/64", "gateway": []string{lan.addr6}})
	x.commitAcked()
	stats := func() obj { return b.Action("/rest/firewall/connection-log/action/stats", obj{}) }
	// CONNFLOOD_DUMP writes the box's ruleset there, to be loaded without the core
	if p := os.Getenv("CONNFLOOD_DUMP"); p != "" {
		if err := os.WriteFile(p, []byte(b.NS.Run("nft", "list", "ruleset")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, 30*time.Second, "the connection log listening", func() bool { return stats()["listening"] == true })
	// The helper, started by the commit, has the core's CPUs; pinned again in case
	helper := num(stats()["helper-pid"])
	// CONNFLOOD_HELPER runs another build of the helper, for an A/B with the same box: renamed over the
	// box's copy, and the running helper killed, so the core starts the other one
	if h := os.Getenv("CONNFLOOD_HELPER"); h != "" {
		data, err := os.ReadFile(h)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(b.dir, "flintwall-connlog")
		if err := os.WriteFile(dst+".new", data, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dst+".new", dst); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(helper, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		eventually(t, 30*time.Second, "another helper", func() bool {
			st := stats()
			p := num(st["helper-pid"])
			return p != 0 && p != helper && st["listening"] == true && st["helper-state"] == "running"
		})
		helper = num(stats()["helper-pid"])
		t.Logf("helper %s, pid %d", h, helper)
	}
	pin(helper)
	// CONNFLOOD_NICE gives the helper's threads that niceness: whether the readers losing messages
	// is the CPU they're given
	if n := os.Getenv("CONNFLOOD_NICE"); n != "" {
		ds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", helper))
		for _, d := range ds {
			if out, err := exec.Command("renice", "-n", n, "-p", d.Name()).CombinedOutput(); err != nil {
				t.Fatalf("renice: %v\n%s", err, out)
			}
		}
		t.Logf("the helper's %d threads at niceness %s", len(ds), n)
	}
	core := b.cmd.Process.Pid
	// CPU time in jiffies: each of the helper's threads, the core's, and the box's CPUs' softirq and busy
	ticks := func(stat string) int {
		f := strings.Fields(stat[strings.LastIndex(stat, ")")+2:])
		u, _ := strconv.Atoi(f[11])
		k, _ := strconv.Atoi(f[12])
		return u + k
	}
	threads := func(pid int) map[string]int {
		m := map[string]int{}
		ds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		for _, d := range ds {
			if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/stat", pid, d.Name())); err == nil {
				m[d.Name()] = ticks(string(b))
			}
		}
		return m
	}
	proc := func(pid int) int {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if len(b) == 0 {
			return 0
		}
		return ticks(string(b))
	}
	boxCPUs := map[string]bool{}
	for _, r := range strings.Split(cpus, ",") {
		lo, hi, ok := strings.Cut(r, "-")
		a, _ := strconv.Atoi(lo)
		z := a
		if ok {
			z, _ = strconv.Atoi(hi)
		}
		for c := a; c <= z; c++ {
			boxCPUs["cpu"+strconv.Itoa(c)] = true
		}
	}
	softirq := func() (si, busy int) {
		b, _ := os.ReadFile("/proc/stat")
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 8 || !boxCPUs[f[0]] {
				continue
			}
			for i, v := range f[1:8] {
				n, _ := strconv.Atoi(v)
				if i == 6 {
					si += n
				}
				if i != 3 && i != 4 {
					busy += n
				}
			}
		}
		return si, busy
	}
	mac := strings.TrimSpace(b.NS.Run("cat", "/sys/class/net/lan0/address"))
	keys := []string{"lost-log-messages", "log-reader-waited-ms", "event-reader-waited-ms", "writing-records-ms", "records", "lost-events", "events-with-no-message", "lost-starts", "late-messages", "event-overruns", "log-overruns"}
	t.Logf("order %v, %d s a run, box on CPUs %s, peers on %s", order, secs, cpus, peer)
	for i, w := range order {
		fam, rate, _ := strings.Cut(w, "@")
		r, _ := strconv.Atoi(rate)
		src, dst, bits := "203.0.113.1", wan.addr4, "8"
		if fam == "6" {
			src, dst, bits = "2001:db8:c::1", wan.addr6, "16"
		}
		before := stats()
		h0, c0 := threads(helper), proc(core)
		si0, busy0 := softirq()
		out, err := exec.Command("ip", "netns", "exec", lan.ns.Name, "taskset", "-c", peer, flood, "e0", mac, fam, "syn", src, dst, "5201",
			strconv.Itoa(secs), "4", bits, strconv.Itoa(r/4)).CombinedOutput()
		if err != nil {
			t.Fatalf("flood: %v\n%s", err, out)
		}
		sent := 0
		for _, f := range strings.Fields(string(out)) {
			if v, ok := strings.CutPrefix(f, "sent="); ok {
				sent, _ = strconv.Atoi(v)
			}
		}
		h1, c1 := threads(helper), proc(core)
		si1, busy1 := softirq()
		// The records of the last connections come within a few seconds, as the lab's sleep 6
		time.Sleep(6 * time.Second)
		after := stats()
		var line []string
		d := map[string]int{}
		for _, k := range keys {
			d[k] = num(after[k]) - num(before[k])
			line = append(line, fmt.Sprintf("%s %d", k, d[k]))
		}
		// As a share of one CPU over the flood: each helper thread that worked, the core, and the
		// box's CPUs' softirq and busy, summed
		var hs []string
		for tid, v := range h1 {
			if d := v - h0[tid]; d > 0 {
				hs = append(hs, fmt.Sprintf("%s:%d%%", tid, d*100/secs/100))
			}
		}
		slices.Sort(hs)
		t.Logf("run %d IPv%s %d/s: sent %d, lost %.0f%% of 4 a connection | %s | helper threads %v, core %d%%, box softirq %d%%, busy %d%%",
			i+1, fam, r, sent, float64(d["lost-log-messages"])*100/float64(4*max(sent, 1)), strings.Join(line, ", "),
			hs, (c1-c0)*100/secs/100, (si1-si0)*100/secs/100, (busy1-busy0)*100/secs/100)
		// The helper's memory (S-4): the address space and the resident set, and their peaks
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", helper)); err == nil {
			var vm []string
			for _, l := range strings.Split(string(b), "\n") {
				for _, k := range []string{"VmPeak:", "VmSize:", "VmHWM:", "VmRSS:"} {
					if strings.HasPrefix(l, k) {
						vm = append(vm, strings.Join(strings.Fields(l), " "))
					}
				}
			}
			t.Logf("run %d helper memory: %s", i+1, strings.Join(vm, ", "))
		}
		if sent == 0 || d["records"] == 0 {
			t.Errorf("run %d: sent %d, %d records", i+1, sent, d["records"])
		}
	}
	t.Logf("helper at the end: %v", stats())
}
