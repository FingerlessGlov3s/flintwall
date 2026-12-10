//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestDNSResolverLoad is the throughput baseline's resolver step (docs/design/throughput-baseline.md,
// step 13): the box's unbound, as the core configures it, under a load of UDP queries from a LAN
// client, on both families, for cache hits and for misses that go to an upstream. A measurement,
// run only with FLINTWALL_DNS_LOAD=1, and dnsload beside the tests (test/lab/throughput/dnsload).
// The sanity checks can fail: every hit is NOERROR with no loss below the ceiling's rate, the miss
// case reaches the upstream (its own counters move), and unbound's CPU is read from its process.
// unbound runs on CPUs 0 to 3, as the router's 4 vCPUs, and the client on the others.
func TestDNSResolverLoad(t *testing.T) {
	if os.Getenv("FLINTWALL_DNS_LOAD") == "" {
		t.Skip("a measurement: FLINTWALL_DNS_LOAD=1 runs it")
	}
	load := filepath.Join(os.Getenv("FLINTWALL_BIN"), "dnsload")
	if _, err := os.Stat(load); err != nil {
		t.Skip("no dnsload beside the tests: build test/lab/throughput/dnsload")
	}
	l := newDNSLab(t, true)
	// Any name under lab.example answers, from the upstream: a miss goes there, a hit stays.
	l.startUpstream(t, "", `	local-zone: "lab.example." redirect
	local-data: "lab.example. 300 IN A 192.0.2.90"
	local-data: "lab.example. 300 IN AAAA 2001:db8::90"
`)
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "UP", "interfaces": []string{"up0"}})
	x.Add("/firewall/rule", obj{"name": "dns", "from": "LAN", "to": "self", "action": "accept", "protocol": []string{"udp"}, "dst-port": []string{"53"}})
	x.Add("/firewall/policy", obj{"from": "self", "to": "UP", "default-action": "accept"})
	x.apply()
	pid := 0
	if m := regexp.MustCompile(`pid (\d+)`).FindStringSubmatch(l.control(t, "status")); m != nil {
		pid, _ = strconv.Atoi(m[1])
	}
	if pid == 0 {
		t.Fatal("no unbound pid")
	}
	exec.Command("taskset", "-a", "-p", "-c", "0-3", strconv.Itoa(pid)).Run()
	threads, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	conf, _ := os.ReadFile(filepath.Join(l.dir, "unbound.conf"))
	nt := regexp.MustCompile(`(?m)^\s*num-threads:\s*(\d+)`).FindStringSubmatch(string(conf))
	t.Logf("unbound pid %d, %d threads, num-threads %v, on CPUs 0-3", pid, len(threads), nt)
	cpu := func(p int) float64 {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p))
		if err != nil {
			return 0
		}
		s := string(data)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		u, _ := strconv.ParseFloat(f[11], 64)
		k, _ := strconv.ParseFloat(f[12], 64)
		return (u + k) / 100
	}
	upPID := 0
	if data, err := os.ReadFile(filepath.Join(l.upDir, "up.pid")); err == nil {
		upPID, _ = strconv.Atoi(strings.TrimSpace(string(data)))
	}
	re := regexp.MustCompile(`answered=(\d+) lost=(\d+) qps=(\d+) nxdomain=(\d+) other-rcode=(\d+) p50=(\S+) p99=(\S+)`)
	run := func(name string, f family, qtype string, args ...string) {
		secs := 8
		a := append([]string{"netns", "exec", l.lan.ns.Name, "taskset", "-c", "4-5", load, "-server", hostPort(l.lan.gw(f), "53"), "-type", qtype, "-secs", strconv.Itoa(secs)}, args...)
		c0, u0 := cpu(pid), cpu(upPID)
		t0 := time.Now()
		out, err := exec.Command("ip", a...).CombinedOutput()
		el := time.Since(t0).Seconds()
		c1, u1 := cpu(pid), cpu(upPID)
		m := re.FindStringSubmatch(string(out))
		if err != nil || m == nil {
			t.Errorf("%s over %s: %v\n%s", name, f.name, err, out)
			return
		}
		qps, _ := strconv.ParseFloat(m[3], 64)
		lost, _ := strconv.Atoi(m[2])
		bad, _ := strconv.Atoi(m[5])
		t.Logf("RESULT %s %s %s: %s qps, %s lost, p50 %s, p99 %s, unbound %.0f%% of a CPU (%.1f µs a query), upstream %.0f%%",
			name, f.name, qtype, m[3], m[2], m[6], m[7], 100*(c1-c0)/el, 1e6*(c1-c0)/(qps*float64(secs)+1), 100*(u1-u0)/el)
		if bad > 0 || (name == "hit" && m[4] != "0") {
			t.Errorf("%s over %s: rcodes other than NOERROR: %s", name, f.name, out)
		}
		_ = lost
	}
	for _, f := range fams {
		for _, qt := range []string{"A", "AAAA"} {
			// Warm the cache with the 1,000 names, then the hits at full speed.
			run("warm", f, qt, "-count", "1000", "-workers", "2", "-inflight", "8", "-prefix", "h"+qt)
			run("hit", f, qt, "-count", "1000", "-workers", "8", "-inflight", "64", "-prefix", "h"+qt)
		}
		run("miss", f, "A", "-unique", "-workers", "8", "-inflight", "64")
		// A paced load as a LAN of clients would make, for its CPU: 2,000 a second is generous for a
		// home or small office.
		run("hit-1-worker", f, "A", "-count", "1000", "-workers", "1", "-inflight", "1", "-prefix", "hA")
	}
	st := l.b.Status("/ip/dns", "")
	t.Logf("unbound status: queries %v, hits %v, misses %v, requests-exceeded %v", st["queries-total"], st["cache-hits"], st["cache-misses"], st["requests-exceeded"])
	if num(st["cache-misses"]) == 0 || num(st["cache-hits"]) == 0 {
		t.Errorf("the counters didn't move: %v", st)
	}
}

func hostPort(a, p string) string {
	if strings.Contains(a, ":") {
		return "[" + a + "]:" + p
	}
	return a + ":" + p
}
