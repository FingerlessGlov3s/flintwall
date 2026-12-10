//go:build linux

package nettest

import (
	"encoding/json"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"
)

// cping pings from inside a container and reports whether every request was answered.
func (l *ctLab) cping(id string, f family, addr string) bool {
	l.t.Helper()
	args := []string{"ping", "-c", "3", "-i", "0.2", "-W", "1", addr}
	if f.v == 6 {
		args = []string{"ping", "-6", "-c", "3", "-i", "0.2", "-W", "1", addr}
	}
	out, _ := l.exec(id, args...)
	return ctPing(l.t, out)
}

// moreNetworks adds a second and a third container network, each a bridge in a zone of its own: apps2
// isolates its ports like apps does, and open doesn't.
func moreNetworks(x *Tx) {
	x.Add("/interface/bridge", obj{"name": "ctnet-apps2"})
	x.Add("/ip/address", obj{"address": ctApps2GW4 + "/24", "interface": "ctnet-apps2"})
	x.Add("/ipv6/address", obj{"address": ctApps2GW6 + "/64", "interface": "ctnet-apps2", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "APPS2", "interfaces": []string{"ctnet-apps2"}})
	x.Add("/container/network", obj{"name": "apps2", "interface": "ctnet-apps2"})
	x.Add("/interface/bridge", obj{"name": "ctnet-open"})
	x.Add("/ip/address", obj{"address": "198.19.0.1/24", "interface": "ctnet-open"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:4::1/64", "interface": "ctnet-open", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "OPEN", "interfaces": []string{"ctnet-open"}})
	x.Add("/container/network", obj{"name": "open", "interface": "ctnet-open", "isolate": false})
}

// TestContainerIsolation is T-CT-3: two containers on one network with isolate=yes can't reach each
// other; on separate networks with a rule between the zones they can, which is the control, and so
// are two on a network with isolate=no, which shows the probe between containers works at all. Both
// families. Across zones nothing passes without the rule, and the reverse direction has none.
func TestContainerIsolation(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{
		"t1": l.toolRow("t1", nil),
		"t2": l.toolRow("t2", nil),
		"t3": l.toolRow("t3", obj{"network": "apps2", "address": "198.18.0.10", "address6": "2001:db8:3::10"}),
		"o1": l.toolRow("o1", obj{"network": "open", "address": "198.19.0.10", "address6": "2001:db8:4::10"}),
		"o2": l.toolRow("o2", obj{"network": "open", "address": "198.19.0.11", "address6": "2001:db8:4::11"}),
	}, moreNetworks)
	addr := func(f family, name string) string {
		return map[string][2]string{"t1": {"192.0.2.10", "2001:db8:1::10"}, "t2": {"192.0.2.11", "2001:db8:1::11"}, "t3": {"198.18.0.10", "2001:db8:3::10"},
			"o1": {"198.19.0.10", "2001:db8:4::10"}, "o2": {"198.19.0.11", "2001:db8:4::11"}}[name][f.v/6]
	}
	for _, f := range both {
		// The control first: containers on a network that doesn't isolate do reach each other, so a
		// probe between containers works.
		if !l.cping(ids["o1"], f, addr(f, "o2")) {
			t.Errorf("%s: control: two containers on the non-isolated network don't reach each other", f.name)
		}
		if l.cping(ids["t1"], f, addr(f, "t2")) {
			t.Errorf("%s: two containers on one isolated network reach each other", f.name)
		}
		if l.cping(ids["t2"], f, addr(f, "t1")) {
			t.Errorf("%s: the second isolated container reaches the first", f.name)
		}
		// Across networks: no policy, no reach.
		if l.cping(ids["t1"], f, addr(f, "t3")) {
			t.Errorf("%s: a container reached another zone's with no policy", f.name)
		}
	}
	x := l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "APPS", "to": "APPS2", "default-action": "accept"})
	x.commitAcked()
	for _, f := range both {
		f := f
		eventually(t, 15*time.Second, f.name+": the container reaches the other zone's once a policy allows it", func() bool { return l.cping(ids["t1"], f, addr(f, "t3")) })
		if l.cping(ids["t3"], f, addr(f, "t1")) {
			t.Errorf("%s: the other direction passed with a policy one way only", f.name)
		}
		// And the rule between zones doesn't open L2 inside the isolated network.
		if l.cping(ids["t1"], f, addr(f, "t2")) {
			t.Errorf("%s: a rule between zones opened the isolated network", f.name)
		}
	}
}

// iperfRate runs iperf3 from the LAN peer to the WAN peer through the box, and returns the received
// rate in bits a second. The median of a few short runs, as a single run varies.
func (l *ctLab) iperfRate(f family) float64 {
	l.t.Helper()
	var rates []float64
	for i := 0; i < 3; i++ {
		// iperf3's control connection is sometimes reset or refused when the box's CPUs are all busy (six loops outside any
		// cgroup, run by this test): a run that failed to connect is made again, up to three times, and says so.
		var out string
		var err error
		for try := 0; try < 3; try++ {
			out, err = l.lan.Try("iperf3", "-J", "-c", f.pick(ctWAN4, ctWAN6), "-t", "4", "-P", "4")
			if err == nil {
				break
			}
			l.t.Logf("iperf3 %s: the control connection failed (try %d), again: %v", f.name, try+1, err)
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			l.t.Fatalf("iperf3 %s: %v\n%s", f.name, err, out)
		}
		var r struct {
			End struct {
				Sum struct {
					Bps float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			} `json:"end"`
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.End.Sum.Bps == 0 {
			l.t.Fatalf("iperf3 %s: no rate in %.300s (%v)", f.name, out, err)
		}
		rates = append(rates, r.End.Sum.Bps)
	}
	sort.Float64s(rates)
	return rates[1]
}

// TestContainerLimits is T-CT-4: a container using all its memory is killed inside its own cgroup,
// and one using all its CPU is throttled to its share, read from the kernel's cgroup files and
// dmesg. A forwarding test through the box, LAN to WAN on both families, holds its rate meanwhile,
// against the same load outside any cgroup as the control, which costs it visibly more.
func TestContainerLimits(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		prereq(t, "no iperf3 on this VM")
	}
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, func(x *Tx) {
		x.Add("/firewall/policy", obj{"from": "APPS", "to": "WAN", "default-action": "accept"})
	})
	loops := []string{"-c", "for i in 1 2 3 4 5 6; do (while :; do :; done) & done; wait"}
	// A container is added in a commit of its own and starts at once, as a commit asks.
	add := func(name string, extra obj) string {
		row := l.toolRow(name, obj{"command": []string{"/bin/sh"}, "args": loops, "restart-policy": "no"})
		for k, v := range extra {
			row[k] = v
		}
		row["name"] = name
		x := l.b.Begin()
		id := x.Add("/container", row)
		x.commitAcked()
		return id
	}

	oomBefore := dmesgCount("Memory cgroup out of memory")
	hog := add("hog", obj{"memory-max": "64M", "args": []string{"-c", "tail /dev/zero"}, "address": "192.0.2.20", "address6": "2001:db8:1::20"})
	eventually(t, 60*time.Second, "the memory hog is killed for its memory", func() bool {
		return l.cstatus(hog)["last-exit-reason"] == "oom-killed"
	})
	if n := dmesgCount("Memory cgroup out of memory"); n <= oomBefore {
		t.Errorf("the kernel logged no cgroup OOM kill for the hog (%d before, %d after)", oomBefore, n)
	}
	// The kill stayed inside the cgroup: the other container still runs.
	if st := l.cstatus(ids["t1"]); st["state"] != "running" {
		t.Errorf("the OOM kill reached another container: %v", st["state"])
	}

	// CPU: the same six loops, in a container limited to half a CPU and in one allowed four.
	cpuRate := func(id string) (usage float64, throttled int64) {
		l.waitState(id, "running", 60*time.Second)
		dir := ctCgroup(t, id)
		time.Sleep(2 * time.Second)
		s0 := ctCgroupStat(t, dir, "cpu.stat")
		time.Sleep(5 * time.Second)
		s1 := ctCgroupStat(t, dir, "cpu.stat")
		return float64(s1["usage_usec"]-s0["usage_usec"]) / 5e6, s1["nr_throttled"]
	}
	capID := add("cpu", obj{"cpu-max": "0.5", "address": "192.0.2.21", "address6": "2001:db8:1::21"})
	capped, thr := cpuRate(capID)
	if thr == 0 {
		t.Errorf("the half-CPU container was never throttled")
	}
	if capped > 0.65 {
		t.Errorf("the half-CPU container used %.2f CPUs", capped)
	}
	t.Logf("six loops in a 0.5 CPU container: %.2f CPUs, throttled %d periods", capped, thr)
	freeID := add("free", obj{"cpu-max": "4", "address": "192.0.2.22", "address6": "2001:db8:1::22"})
	free, _ := cpuRate(freeID)
	t.Logf("the same loops in a 4 CPU container: %.2f CPUs", free)
	if free < 2.0 {
		t.Errorf("control: the same loops in a four-CPU container used only %.2f CPUs", free)
	}
	// Both loads are stopped before the forwarding runs; the capped one starts again for its run.
	stop := func(id string) { l.b.runAction("/rest/container/"+id+"/action/stop", obj{}) }
	start := func(id string) {
		if code, out := l.b.runAction("/rest/container/"+id+"/action/start", obj{}); code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		l.waitState(id, "running", 60*time.Second)
		time.Sleep(time.Second)
	}
	stop(freeID)
	stop(capID)

	// Forwarding through the box on both families: with no load before and after, with the capped
	// load in its cgroup, and with the same load as host processes outside any cgroup.
	l.wan.Run("sh", "-c", "iperf3 -s -D")
	time.Sleep(500 * time.Millisecond)
	for _, f := range both {
		l.iperfRate(f) // warm-up
		base1 := l.iperfRate(f)
		start(capID)
		inCG := l.iperfRate(f)
		stop(capID)
		var procs []*exec.Cmd
		for i := 0; i < 6; i++ {
			c := exec.Command("sh", "-c", "while :; do :; done")
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			procs = append(procs, c)
			// A failed check ends the test at once: the loops must not outlive it and load the next run.
			t.Cleanup(func() { c.Process.Kill() })
		}
		outside := l.iperfRate(f)
		for _, c := range procs {
			c.Process.Kill()
			c.Wait()
		}
		time.Sleep(time.Second)
		base2 := l.iperfRate(f)
		base := (base1 + base2) / 2
		t.Logf("%s: no load %.1f and %.1f Gbit/s, load in the cgroup %.1f (%+.1f%%), the same load outside it %.1f (%+.1f%%)", f.name,
			base1/1e9, base2/1e9, inCG/1e9, (inCG/base-1)*100, outside/1e9, (outside/base-1)*100)
		if inCG < 0.85*base {
			t.Errorf("%s: forwarding fell to %.0f%% with the load inside its cgroup", f.name, inCG/base*100)
		}
		if outside >= inCG || outside > 0.9*base {
			t.Errorf("%s: control: the load outside a cgroup cost no more than inside one (%.1f vs %.1f of %.1f Gbit/s)", f.name, outside/1e9, inCG/1e9, base/1e9)
		}
	}
}

// dmesgCount counts the kernel log's lines holding some text.
func dmesgCount(text string) int {
	out, _ := exec.Command("dmesg").Output()
	return strings.Count(string(out), text)
}

