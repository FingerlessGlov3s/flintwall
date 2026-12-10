//go:build linux

package nettest

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBGPKernelMetricChange changes only the kernel metric of a BGP route, many times, on a BIRD whose
// route ids have all been used once, and reads the kernel's route after each change, both families
// A change of distance-external is applied by the core as a soft
// configure and a reload of the filters, so the new route reaches BIRD's table and the kernel
// protocol's scan at about the same moment. BIRD's kernel scan compares only the next hop; with the
// synced mark of a reused id set, a scan that takes the kernel's old-metric route for the new route
// leaves the kernel at the old metric for good. Each change reads every kernel line for the prefix, so
// a stale route and a second route are told apart, and a failure keeps the kernel's lines, BIRD's
// route (with its id), what BIRD says it exported to the kernel protocol, and the kernel protocol's
// trace from the commit on.
//
// The ids are aged first: the neighbour announces FW_ES_KM_AGE prefixes per family (256 by default),
// the box writes each to the kernel, and the neighbour withdraws them, so every low id of each table
// has been written once and its synced mark is set. FW_ES_KM_ROUNDS (20 by default) is the number of
// times the distance goes to 30 and back.
//
// The trace: with FW_ES_KM_DEBUG=always, /routing/bird debug is routes, events and packets from the
// start (a debug command on the control socket is undone by the next configure, which every change
// is), so every change's trace is kept. The logging moves the timing: with it on, the run of
// 2026-11-24 hit nothing in 36 changes, against both families in the second round without it. So by
// default the trace is turned on only after a change has failed, on the control socket, and two scans
// are traced: what follows the failure, not the race that made it.
func TestBGPKernelMetricChange(t *testing.T) {
	e := newBGPLab(t)
	always := os.Getenv("FW_ES_KM_DEBUG") == "always"
	if always {
		x := e.b.Begin()
		x.Set("/routing/bird", "", obj{"debug": []string{"routes", "events", "packets"}})
		if r := x.Commit(); r.Status != "applied" {
			t.Fatalf("the debug setting was not applied: %s", r)
		}
	}
	prefix := map[string]string{"ipv4": "192.0.2.0/24", "ipv6": "2001:db8:300::/48"}
	age := envInt("FW_ES_KM_AGE", 256)
	rounds := envInt("FW_ES_KM_ROUNDS", 20)
	if age > 0 {
		ageRouteIDs(t, e, age)
	}
	for _, f := range both {
		t.Logf("%s: the route's id before the first change is %s (aged %d ids)", f.name, birdRouteID(e, prefix[f.name]), age)
	}
	stale := map[string]int{}
	changes := 0
	for i := 0; i < rounds; i++ {
		for _, step := range []struct {
			value any
			want  string
		}{{30, "30006"}, {nil, "20006"}} {
			mark := sysLogMark(e)
			x := e.b.Begin()
			x.Set("/routing/bgp/instance", e.inst, obj{"distance-external": step.value})
			if r := x.Commit(); r.Status != "applied" {
				t.Fatalf("round %d: distance-external=%v was not applied: %s", i, step.value, r)
			}
			changes++
			got := map[string]string{}
			ok := poll(60*time.Second, func() bool {
				all := true
				for _, f := range both {
					got[f.name] = kernelMetrics(e, f, prefix[f.name])
					all = all && got[f.name] == step.want
				}
				return all
			})
			for _, f := range both {
				id := birdRouteID(e, prefix[f.name])
				bm := e.routeAttrOf(f, prefix[f.name], "krt_metric")
				if got[f.name] == step.want {
					t.Logf("round %d %s distance-external=%v: kernel %s, BIRD krt_metric %s, id %s\n%s", i, f.name, step.value, got[f.name], bm, id, kernelTrace(e, f, prefix[f.name], mark))
					continue
				}
				stale[f.name]++
				if !always {
					// What the next two scans do with the stale route.
					from := sysLogMark(e)
					e.birdc("debug " + f.pick("kernel4_254", "kernel6_254") + " { routes, events, packets }")
					time.Sleep(45 * time.Second)
					mark = from
				}
				t.Errorf("round %d %s distance-external=%v: the kernel reads %s for 60 s, not %s (BIRD krt_metric %s, id %s)\n%s",
					i, f.name, step.value, got[f.name], step.want, bm, id, kernelMetricState(e, f, prefix[f.name], mark))
			}
			if !ok {
				// The next change moves the route again: take it from a known state.
				time.Sleep(time.Second)
			}
		}
	}
	t.Logf("%d metric-only changes: the kernel kept the old metric on IPv4 %d times, on IPv6 %d times", changes, stale["ipv4"], stale["ipv6"])
}

// ageRouteIDs makes the neighbour announce n prefixes per family, waits until the box has written each
// to the kernel, then withdraws them and waits until they are gone: every id up to about n in each of
// the box's tables then has its synced mark set in BIRD's kernel protocol.
func ageRouteIDs(t *testing.T, e *bgpEnv, n int) {
	t.Helper()
	n = min(n, 256) // the prefixes are 198.19.0-255.0/24 and 2001:db8:4000-40ff::/48
	add := []string{"configure terminal", "router bgp 64500", "address-family ipv4 unicast"}
	del := []string{"configure terminal", "router bgp 64500", "address-family ipv4 unicast"}
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("198.19.%d.0/24", i)
		add, del = append(add, "network "+p), append(del, "no network "+p)
	}
	add, del = append(add, "exit-address-family", "address-family ipv6 unicast"), append(del, "exit-address-family", "address-family ipv6 unicast")
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("2001:db8:4%03x::/48", i)
		add, del = append(add, "network "+p), append(del, "no network "+p)
	}
	count := func(f family, pat string) int {
		out, _ := e.b.NS.Try("ip", f.flag, "route", "show", "proto", "bird")
		return strings.Count(out, pat)
	}
	e.fa.vtyshAll(add...)
	if !poll(120*time.Second, func() bool { return count(ipv4, "198.19.") >= n && count(ipv6, "2001:db8:4") >= n }) {
		t.Fatalf("ageing: the kernel has %d of %d IPv4 and %d of %d IPv6 prefixes from the neighbour", count(ipv4, "198.19."), n, count(ipv6, "2001:db8:4"), n)
	}
	e.fa.vtyshAll(del...)
	if !poll(120*time.Second, func() bool { return count(ipv4, "198.19.") == 0 && count(ipv6, "2001:db8:4") == 0 }) {
		t.Fatalf("ageing: %d IPv4 and %d IPv6 aged prefixes are still in the kernel", count(ipv4, "198.19."), count(ipv6, "2001:db8:4"))
	}
}

var routeIDRE = regexp.MustCompile(`\bid (\d+)`)

// birdRouteID is the id BIRD's table gives its best route for a prefix (show route all's internal values).
func birdRouteID(e *bgpEnv, prefix string) string {
	if m := routeIDRE.FindStringSubmatch(e.birdc("show route " + prefix + " all")); m != nil {
		return m[1]
	}
	return "?"
}

// kernelMetrics is the metric of every route the main table has for a prefix, of any protocol, joined by
// commas: one route reads as its metric, none as "absent", and two as both, so a stale route left beside
// the new one is not read as one route.
func kernelMetrics(e *bgpEnv, f family, prefix string) string {
	out, _ := e.b.NS.Try("ip", f.flag, "route", "show", prefix)
	var ms []string
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		m := metricRE.FindStringSubmatch(ln)
		if m == nil {
			ms = append(ms, "none")
			continue
		}
		ms = append(ms, m[1])
	}
	if len(ms) == 0 {
		return "absent"
	}
	return strings.Join(ms, ",")
}

// sysLogMark is the number of lines in the system log, to read the trace from a point on.
func sysLogMark(e *bgpEnv) int {
	out, _ := e.b.NS.Try("sh", "-c", "wc -l < /var/log/messages")
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	return n
}

// kernelMetricState is what a failed kernel-metric read keeps: every kernel line for the prefix in every
// table, BIRD's route with its attributes and id, what BIRD says it exported to the main table's
// kernel protocol, the family's session, and the kernel protocol's trace for the prefix since the log
// line from.
func kernelMetricState(e *bgpEnv, f family, prefix string, from int) string {
	kp := f.pick("kernel4_254", "kernel6_254")
	k, _ := e.b.NS.Try("ip", f.flag, "-d", "route", "show", "table", "all", prefix)
	lg := kernelTrace(e, f, prefix, from)
	return "kernel:\n" + k +
		"\nBIRD's route:\n" + e.birdc("show route "+prefix+" all") +
		"\nexported to " + kp + ":\n" + e.birdc("show route "+prefix+" exported "+kp+" all") +
		"\nsession:\n" + strings.Join(e.block(f), "\n") +
		"\ntrace:\n" + lg
}

// kernelTrace is the kernel protocol's trace for a prefix since a log line, with the scans' start lines
// of both families (they share one scan) and the reloads, so the order of scan, reimport and export shows.
func kernelTrace(e *bgpEnv, f family, prefix string, from int) string {
	kp := f.pick("kernel4_254", "kernel6_254")
	lg, _ := e.b.NS.Try("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -F -e kernel4_254 -e kernel6_254 | grep -F -e '%s' -e Scanning -e Reloading -e Netlink | grep -F -e '%s' -e Scanning | tail -n 60", from+1, strings.Split(prefix, "/")[0], kp))
	return lg
}

// envInt is an integer from the environment, or a default.
func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}
