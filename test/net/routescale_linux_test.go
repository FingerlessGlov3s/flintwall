//go:build linux

package nettest

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// TestRoutingScale is the routing-scale measurement of A-1360: the real flintwalld with a full table
// learned by BGP, about 1.3 million routes on both families, while the feed flaps its default routes.
// It reads the core's CPU and how long an owned route removed behind its back, in each family, takes
// to come back. It needs the feed VM running test/lab/routing-scale/feed.sh on the same test VLAN as
// the NIC FLINTWALL_ROUTESCALE_NIC of this VM, which the box takes for the run. Asked for with
// FLINTWALL_ROUTESCALE=1.
//
// The thresholds come from the measurements before the lean read, on the same VMs and table: the
// core's CPU idle and under the flap (FLINTWALL_ROUTESCALE_MAX_IDLE_CPU, FLINTWALL_ROUTESCALE_MAX_CPU,
// percent of one CPU) and each owned route's repair (FLINTWALL_ROUTESCALE_MAX_RESTORE_MS). Each set to
// 0 measures without judging.
// The positive controls: the table is really there, the default really flaps in the box's kernel, and
// each owned route does come back.
func TestRoutingScale(t *testing.T) {
	if os.Getenv("FLINTWALL_ROUTESCALE") != "1" {
		t.Skip("a measurement on the routing-scale VMs: set FLINTWALL_ROUTESCALE=1 (see the test)")
	}
	nic := envOr("FLINTWALL_ROUTESCALE_NIC", "eth1")
	want4, want6 := envNum("FLINTWALL_ROUTESCALE_V4", 1000000), envNum("FLINTWALL_ROUTESCALE_V6", 230000)
	// From the runs before the lean read (master):
	// idle 201% and 261%, flapping 291% and 297%, the slower family's route back after 17.3 s and 17.4 s.
	// After, flapping was 138% to 193%: the line is between the two.
	maxIdle := envNum("FLINTWALL_ROUTESCALE_MAX_IDLE_CPU", 100)
	maxCPU := envNum("FLINTWALL_ROUTESCALE_MAX_CPU", 240)
	maxRestore := time.Duration(envNum("FLINTWALL_ROUTESCALE_MAX_RESTORE_MS", 10000)) * time.Millisecond
	window := time.Duration(envNum("FLINTWALL_ROUTESCALE_WINDOW_S", 60)) * time.Second
	b := newBox(t, "fw")
	run(t, "ip", "link", "set", nic, "netns", b.NS.Name, "name", "wan0")
	t.Cleanup(func() { try("ip", "-n", b.NS.Name, "link", "set", "wan0", "netns", "1", "name", nic) })
	b.NS.IP("link", "set", "wan0", "up")
	b.Start()
	pid := b.cmd.Process.Pid
	if comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); strings.TrimSpace(string(comm)) != "flintwalld" {
		t.Fatalf("pid %d is %q, not the daemon", pid, comm)
	}
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.2/24", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:2122::2/64", "interface": "wan0"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	peerIDs := map[string]string{}
	for _, p := range []struct{ name, addr string }{{"feed4", "192.0.2.1"}, {"feed6", "2001:db8:2122::1"}} {
		peerIDs[p.name] = x.Add("/routing/bgp/peer", obj{"name": p.name, "instance": inst, "remote-address": p.addr, "remote-as": 64513, "in-filter": "all",
			"source-interface": "wan0", "hold-time": 240, "keepalive-time": 80, "guard": false, "receive-limit": 2000000, "receive-limit-ipv6": 500000})
	}
	// The owned routes whose repair is timed, one each family.
	ownedRoute4 := x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.1"}})
	ownedRoute6 := x.Add("/ipv6/route", obj{"dst-address": "2001:db8:100::/48", "gateway": []string{"2001:db8:2122::1"}})
	x.Commit()
	owned := []struct{ fam, dst string }{{"-4", "198.51.100.0/24"}, {"-6", "2001:db8:100::/48"}}
	metric := map[string]string{}
	for _, o := range owned {
		eventually(t, 30*time.Second, o.dst+" installed", func() bool {
			metric[o.dst] = exactMetric(b.NS, o.fam, o.dst)
			return metric[o.dst] != ""
		})
	}

	// The table: BGP's routes in the box's kernel, counted by iproute2.
	t0 := time.Now()
	eventually(t, 15*time.Minute, "the full table in the kernel", func() bool {
		n4, n6 := countBird(b.NS, "-4"), countBird(b.NS, "-6")
		t.Logf("%s: %d IPv4 and %d IPv6 BGP routes in the kernel", time.Since(t0).Round(time.Second), n4, n6)
		if n4 >= want4 && n6 >= want6 {
			return true
		}
		time.Sleep(10 * time.Second)
		return false
	})
	// Converged, and the passes that followed it done.
	time.Sleep(30 * time.Second)
	idle := cpuOver(t, pid, 30*time.Second)
	t.Logf("core CPU with the table and nothing flapping: %.0f%% of one CPU", idle)

	// (1), (2), (3) (A-3838): what the reads that parse the whole table cost on
	// it, the time each takes and what it answers. Logged, not asserted: the line is the owner's call.
	{
		timed := func(what string, f func() (int, int)) {
			t0 := time.Now()
			code, n := f()
			t.Logf("full table: %s took %s (HTTP %d, %d bytes)", what, time.Since(t0).Round(time.Millisecond), code, n)
		}
		for _, r := range []struct{ name, path, id string }{{"IPv4", ipfam.Route4, ownedRoute4}, {"IPv6", ipfam.Route6, ownedRoute6}} {
			for _, act := range []string{"explain", "reapply"} {
				act, id, table := act, r.id, r.path
				timed(r.name+" owned route "+act, func() (int, int) {
					c, d := b.do("POST", "/rest"+table+"/"+id+"/action/"+act, "", obj{})
					return c, len(d)
				})
			}
		}
		for _, table := range []string{ipfam.Route4, ipfam.Route6} {
			table := table
			timed("GET /rest"+table+" (the route view, no query)", func() (int, int) {
				c, d := b.do("GET", "/rest"+table, "", nil)
				t.Logf("  answer: %.300s", d)
				return c, len(d)
			})
			timed("GET /rest"+table+"?limit=100", func() (int, int) { c, d := b.do("GET", "/rest"+table+"?limit=100", "", nil); return c, len(d) })
			timed("GET /rest"+table+"?table=main&limit=100", func() (int, int) {
				c, d := b.do("GET", "/rest"+table+"?table=main&limit=100", "", nil)
				return c, len(d)
			})
		}
		for _, peer := range []string{"feed4", "feed6"} {
			peer := peer
			timed("show-routes of peer "+peer, func() (int, int) {
				c, d := b.do("POST", "/rest/routing/bgp/peer/"+peerIDs[peer]+"/action/show-routes", "", obj{})
				if c != 200 || len(d) < 600 {
					t.Logf("  answer: %.300s", d)
				}
				return c, len(d)
			})
		}
	}

	// The default flaps, every second, both families.
	feed(t, b.NS, "flap 1000")
	t.Cleanup(func() { feed(t, b.NS, "stop") })
	var flips atomic.Int64
	mon := exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "monitor", "route")
	out, err := mon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l := strings.TrimPrefix(sc.Text(), "Deleted ")
			if strings.HasPrefix(l, "default ") && strings.Contains(l, "proto bird") {
				flips.Add(1)
			}
		}
	}()
	time.Sleep(5 * time.Second)
	flips.Store(0)
	restore := map[string]time.Duration{}
	cpuDone := make(chan float64)
	go func() { cpuDone <- cpuOver(t, pid, window) }()
	for i, o := range owned {
		time.Sleep(window / 3)
		at := time.Now()
		b.NS.IP(o.fam, "route", "del", o.dst, "metric", metric[o.dst])
		for exactMetric(b.NS, o.fam, o.dst) == "" {
			if time.Since(at) > time.Minute {
				t.Fatalf("%s, removed during the flap, wasn't put back in a minute", o.dst)
			}
			time.Sleep(20 * time.Millisecond)
		}
		restore[o.dst] = time.Since(at)
		t.Logf("owned route %d, %s, removed during the flap: back after %s", i+1, o.dst, restore[o.dst].Round(time.Millisecond))
	}
	busy := <-cpuDone
	n := flips.Load()
	t.Logf("core CPU while the default flapped: %.0f%% of one CPU over %s, %d default route changes in the kernel (idle %.0f%%)", busy, window, n, idle)
	// The positive control: the flap reached the kernel, both families, about twice a second.
	if n < int64(window.Seconds()) {
		t.Fatalf("only %d default route changes in %s: the flap didn't reach the box, so nothing was measured", n, window)
	}
	if maxIdle > 0 && idle > float64(maxIdle) {
		t.Errorf("the core used %.0f%% of a CPU with nothing flapping, over %d%%", idle, maxIdle)
	}
	if maxCPU > 0 && busy > float64(maxCPU) {
		t.Errorf("the core used %.0f%% of a CPU under the flap, over %d%%", busy, maxCPU)
	}
	for _, o := range owned {
		if maxRestore > 0 && restore[o.dst] > maxRestore {
			t.Errorf("%s came back after %s, over %s", o.dst, restore[o.dst].Round(time.Millisecond), maxRestore)
		}
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envNum(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

// exactMetric is the metric of the route to dst in main, by iproute2, or "" when there is none.
func exactMetric(n *NS, fam, dst string) string {
	out, _ := n.Try("ip", fam, "route", "show", "table", "main", "exact", dst)
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "metric" {
			return f[i+1]
		}
	}
	if strings.TrimSpace(out) != "" && fam == "-4" {
		return "0"
	}
	return ""
}

// countBird counts BGP's routes in main, by iproute2's protocol filter, a line each.
func countBird(n *NS, fam string) int {
	cmd := exec.Command("ip", "netns", "exec", n.Name, "ip", fam, "route", "show", "table", "main", "proto", "bird")
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	return bytes.Count(out, []byte("\n"))
}

// cpuOver is the CPU the process used over d, user and system, in percent of one CPU.
func cpuOver(t *testing.T, pid int, d time.Duration) float64 {
	t.Helper()
	read := func() float64 {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Errorf("reading the daemon's CPU: %v", err) // from a goroutine too, so not Fatal
			return 0
		}
		// After the command's name in brackets: state is field 3, utime 14 and stime 15.
		f := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+2:]))
		u, _ := strconv.ParseFloat(f[11], 64)
		s, _ := strconv.ParseFloat(f[12], 64)
		return u + s
	}
	a, t0 := read(), time.Now()
	time.Sleep(d)
	b := read()
	return 100 * (b - a) / 100 / time.Since(t0).Seconds() // ticks of 100 a second
}

// feed asks the feed's flapper, from the box's side of the test VLAN, and fails unless it says ok.
func feed(t *testing.T, n *NS, cmd string) {
	t.Helper()
	py := `import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(sys.argv[1].encode(),("192.0.2.1",7999)); print(s.recvfrom(256)[0].decode())`
	out, err := n.Try("python3", "-c", py, cmd)
	if err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("the feed's flapper, asked %q: %v %s", cmd, err, out)
	}
}
