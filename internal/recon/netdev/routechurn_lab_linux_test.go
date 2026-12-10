package netdev

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/state"
)

// TestRouteChurnLab measures what route churn costs the core on a real kernel with a big table (A-990). It is asked for with FLINTWALL_ROUTECHURN_LAB=1, needs root, and has to run in its own network
// namespace, which it fills with routes, so the box's own table is never touched:
//
//	ip netns add fwchurn
//	ip netns exec fwchurn env FLINTWALL_ROUTECHURN_LAB=1 ROUTECHURN_N=500000 ./netdevtest -test.run TestRouteChurnLab -test.v
//
// ROUTECHURN_N is the IPv4 route count (a fifth as many IPv6 are added), ROUTECHURN_SECONDS the length of
// each churn run (10), ROUTECHURN_FLAPS how many routes flap in each 100 ms step (200). The routes are
// BIRD's (protocol 12), in the namespace's main table; IPv4 in 10.0.0.0/8, IPv6 in 2001:db8::/32.
func TestRouteChurnLab(t *testing.T) {
	if os.Getenv("FLINTWALL_ROUTECHURN_LAB") == "" {
		t.Skip("a measurement: set FLINTWALL_ROUTECHURN_LAB=1, in its own network namespace (see the test)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("this needs root")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	init, _ := os.Readlink("/proc/1/ns/net")
	if self == init {
		t.Fatal("this must run in its own network namespace (ip netns exec), as it fills the routing table")
	}
	n := envInt("ROUTECHURN_N", 100_000)
	secs := envInt("ROUTECHURN_SECONDS", 10)
	flaps := envInt("ROUTECHURN_FLAPS", 200)
	dir := t.TempDir()

	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "10.255.0.1/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")

	// The table: BIRD's routes by one batch each family.
	line := func(i int, v6 bool, verb string) string {
		if v6 {
			return fmt.Sprintf("route %s 2001:db8:%x:%x::/64 via 2001:db8:ffff::2 dev d0 proto bird metric 1024\n", verb, i>>16, i&0xffff)
		}
		return fmt.Sprintf("route %s 10.%d.%d.%d/32 via 10.255.0.2 dev d0 proto bird metric 32\n", verb, 1+(i>>16), (i>>8)&0xff, i&0xff)
	}
	batch := func(name string, lines string) {
		t.Helper()
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("ip", "-force", "-batch", f).CombinedOutput(); err != nil {
			t.Fatalf("ip -batch %s: %v: %.300s", name, err, out)
		}
	}
	t0 := time.Now()
	var b4, b6 strings.Builder
	for i := 0; i < n; i++ {
		b4.WriteString(line(i, false, "add"))
	}
	for i := 0; i < n/5; i++ {
		b6.WriteString(line(i, true, "add"))
	}
	batch("v4", b4.String())
	batch("v6", b6.String())
	t.Logf("table loaded: %d IPv4 + %d IPv6 routes in %s", n, n/5, time.Since(t0).Round(time.Millisecond))
	// One owned route of the config's, to watch repair latency on.
	ip("route", "add", "198.51.100.0/24", "via", "10.255.0.2", "dev", "d0", "proto", "static", "metric", "20")

	set, err := New(Options{Root: filepath.Join(dir, "state"), IprouteDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	var routes *Routes
	for _, s := range set.Subsystems {
		if r, ok := s.(*Routes); ok {
			routes = r
		}
	}
	if routes == nil {
		t.Fatal("no routes subsystem")
	}
	k := set.Kernel

	// The cost of one pass's reads, in the shape the pass had (listRoutes for the defaults, then
	// Actual in ReadActual, Verify, Foreign and Alerts) and in the shape it has now.
	ctx := context.Background()
	oldPass := func() {
		links, _ := readLinks()
		_, _ = listRoutes(links)
		for i := 0; i < 4; i++ {
			if _, err := routes.Actual(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	newPass := func() {
		k.refreshDefaults(allNamed)
		if _, err := routes.Actual(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := routes.verifyRead(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = routes.recentRead(ctx)
		_, _ = routes.recentRead(ctx)
	}
	for _, p := range []struct {
		name string
		f    func()
	}{{"old pass reads", oldPass}, {"new pass reads", newPass}} {
		wall, cpu := measure(func() {
			for i := 0; i < 3; i++ {
				p.f()
			}
		})
		t.Logf("%s: %s wall, %s CPU per pass (mean of 3), %d routes", p.name, (wall / 3).Round(time.Millisecond), (cpu / 3).Round(time.Millisecond), n+n/5)
	}

	// Churn: flaps BIRD routes (not in the config) every 100 ms for secs seconds, with a watcher that
	// does what the state watcher does: a pass 200 ms after the first event, then again for what came
	// during it. The pass is the shape under test.
	flapV4 := func(verb string) string {
		var sb strings.Builder
		for i := 0; i < flaps; i++ {
			sb.WriteString(line(i*7, false, verb))
		}
		return sb.String()
	}
	flapV6 := func(verb string) string {
		var sb strings.Builder
		for i := 0; i < flaps/5+1; i++ {
			sb.WriteString(line(i*7, true, verb))
		}
		return sb.String()
	}
	// Default routes, for the churn that does matter: BIRD's default coming and going.
	defaults := func(verb string) string {
		return "route " + verb + " default via 10.255.0.2 dev d0 proto bird metric 32\nroute " + verb + " default via 2001:db8:ffff::2 dev d0 proto bird metric 1024\n"
	}
	prefixFlap := flapV4("del") + flapV6("del") + flapV4("add") + flapV6("add")
	if err := os.WriteFile(filepath.Join(dir, "flap-prefixes"), []byte(prefixFlap), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "flap-default"), []byte(defaults("del")+defaults("add")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{
		"prefixes, before: every event leads to a pass, old read shape",
		"prefixes, after: filtered events, new read shape",
		"default routes, before: every event leads to a pass, old read shape",
		"default routes, after: filtered events, new read shape",
	} {
		before := strings.Contains(mode, "before")
		flapFile := "flap-prefixes"
		if strings.HasPrefix(mode, "default") {
			flapFile = "flap-default"
		}
		kk, rr, _ := freshKernel(t, dir)
		if !before {
			rr.verifyRead(ctx) // the first Verify: the set of keys the core wants, here one static route
			kk.routeEv.setManaged([]RouteSpec{{Key: "198.51.100.0/24 table 254 metric 20"}}, nil)
		}
		changes := make(chan state.Change, 256)
		cctx, cancel := context.WithCancel(ctx)
		if err := kk.Subscribe(cctx, changes); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var passStarts []time.Time
		passes, events := 0, 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			var settle <-chan time.Time
			for {
				select {
				case <-cctx.Done():
					return
				case <-changes:
					mu.Lock()
					events++
					mu.Unlock()
					if settle == nil {
						settle = time.After(200 * time.Millisecond)
					}
				case <-settle:
					settle = nil
					mu.Lock()
					passes++
					passStarts = append(passStarts, time.Now())
					mu.Unlock()
					if before {
						links, _ := readLinks()
						_, _ = listRoutes(links)
						for i := 0; i < 4; i++ {
							_, _ = rr.Actual(cctx)
						}
					} else {
						kk.refreshDefaults(allNamed)
						_, _ = rr.Actual(cctx)
						_, _ = rr.verifyRead(cctx)
						_, _ = rr.recentRead(cctx)
						_, _ = rr.recentRead(cctx)
					}
				}
			}
		}()
		stopChurn := make(chan struct{})
		churned := make(chan int)
		go func() {
			steps := 0
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stopChurn:
					churned <- steps
					return
				case <-tick.C:
					_ = exec.Command("ip", "-force", "-batch", filepath.Join(dir, flapFile)).Run()
					steps++
				}
			}
		}()
		time.Sleep(500 * time.Millisecond) // let the churn start
		var latency time.Duration
		wall, cpu := measure(func() {
			deadline := time.After(time.Duration(secs) * time.Second)
			// Half way through, remove the route the core owns, as someone might, and see how long
			// until a pass starts that can see it gone.
			half := time.After(time.Duration(secs) * time.Second / 2)
		loop:
			for {
				select {
				case <-half:
					at := time.Now()
					ip("route", "del", "198.51.100.0/24", "metric", "20")
					for {
						mu.Lock()
						var first time.Time
						for _, s := range passStarts {
							if s.After(at) {
								first = s
								break
							}
						}
						mu.Unlock()
						if !first.IsZero() {
							latency = first.Sub(at)
							break
						}
						time.Sleep(5 * time.Millisecond)
					}
					ip("route", "add", "198.51.100.0/24", "via", "10.255.0.2", "dev", "d0", "proto", "static", "metric", "20")
				case <-deadline:
					break loop
				}
			}
		})
		close(stopChurn)
		steps := <-churned
		cancel()
		<-done
		mu.Lock()
		t.Logf("%s: %d flap steps (%d route events sent by the kernel), %d events reached the watcher, %d passes in %s = %.2f passes/s; core CPU %.0f%% of one CPU; a route removed during the churn was seen by a pass that started %s later; dropped by the filter %d, passed %d",
			mode, steps, steps*flapEvents(flapFile, flaps), events, passes, wall.Round(time.Millisecond), float64(passes)/wall.Seconds(), 100*cpu.Seconds()/wall.Seconds(), latency.Round(time.Millisecond), kk.routeEv.dropped.Load(), kk.routeEv.passed.Load())
		mu.Unlock()
	}
}

func freshKernel(t *testing.T, dir string) (*Kernel, *Routes, *Set) {
	t.Helper()
	set, err := New(Options{Root: filepath.Join(dir, "state-"+strconv.FormatInt(time.Now().UnixNano(), 36)), IprouteDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range set.Subsystems {
		if r, ok := s.(*Routes); ok {
			return set.Kernel, r, set
		}
	}
	t.Fatal("no routes subsystem")
	return nil, nil, nil
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// measure runs f and says how long it took and how much CPU this process used meanwhile.
func measure(f func()) (wall, cpu time.Duration) {
	var a, b unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &a)
	t0 := time.Now()
	f()
	wall = time.Since(t0)
	_ = unix.Getrusage(unix.RUSAGE_SELF, &b)
	tv := func(x unix.Timeval) time.Duration {
		return time.Duration(x.Sec)*time.Second + time.Duration(x.Usec)*time.Microsecond
	}
	return wall, tv(b.Utime) + tv(b.Stime) - tv(a.Utime) - tv(a.Stime)
}

// flapEvents is how many route events one run of a flap file makes.
func flapEvents(file string, flaps int) int {
	if file == "flap-default" {
		return 4
	}
	return flaps*2 + (flaps/5+1)*2
}

// TestRouteEventsFromTheKernel holds the event filter to a real kernel's messages, IPv4 and IPv6: what
// nobody here wants is dropped, and each thing that matters comes through (A-990). It runs where
// TestRouteChurnLab does.
func TestRouteEventsFromTheKernel(t *testing.T) {
	if os.Getenv("FLINTWALL_ROUTECHURN_LAB") == "" {
		t.Skip("a measurement: set FLINTWALL_ROUTECHURN_LAB=1, in its own network namespace (see TestRouteChurnLab)")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	init, _ := os.Readlink("/proc/1/ns/net")
	if os.Geteuid() != 0 || self == init {
		t.Fatal("this needs root, in its own network namespace (ip netns exec)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "d0").Run() // from TestRouteChurnLab, if it ran first in this namespace
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "10.255.0.1/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
	k, _, _ := freshKernel(t, t.TempDir())
	k.routeEv.setManaged([]RouteSpec{
		{Key: "198.51.100.0/24 table 254 metric 20"},
		{Key: "2001:db8:100::/48 table 254 metric 1024"},
		{Key: "203.0.113.0/25 table 300 metric 1000"},
	}, map[string]bool{"2001:db8:200::/48 table 254 metric 1024": true})
	changes := make(chan state.Change, 1024)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := k.Subscribe(ctx, changes); err != nil {
		t.Fatal(err)
	}
	drain := func() {
		for {
			select {
			case <-changes:
			case <-time.After(300 * time.Millisecond):
				return
			}
		}
	}
	drain()
	// got says whether any route event reached the watcher while f ran.
	got := func(f func()) bool {
		t.Helper()
		f()
		select {
		case c := <-changes:
			_ = c
			drain()
			return true
		case <-time.After(500 * time.Millisecond):
			return false
		}
	}
	gw4, gw6 := "10.255.0.2", "2001:db8:ffff::2"
	for _, c := range []struct {
		name string
		args []string
		del  []string
		want bool
	}{
		{"bird v4 prefix nobody wants", []string{"route", "add", "10.77.0.0/24", "via", gw4, "dev", "d0", "proto", "12", "metric", "32"}, []string{"route", "del", "10.77.0.0/24", "metric", "32"}, false},
		{"bird v6 prefix nobody wants", []string{"route", "add", "2001:db8:7700::/48", "via", gw6, "dev", "d0", "proto", "12", "metric", "1024"}, []string{"route", "del", "2001:db8:7700::/48", "metric", "1024"}, false},
		{"bird v6 host route nobody wants", []string{"route", "add", "2001:db8:7701::9/128", "via", gw6, "dev", "d0", "proto", "12", "metric", "1024"}, []string{"route", "del", "2001:db8:7701::9/128", "metric", "1024"}, false},
		{"router advertisement route", []string{"route", "add", "2001:db8:7702::/64", "via", gw6, "dev", "d0", "proto", "9", "metric", "1024"}, []string{"route", "del", "2001:db8:7702::/64", "metric", "1024"}, false},
		{"dhcp classless route", []string{"route", "add", "10.78.0.0/16", "via", gw4, "dev", "d0", "proto", "16", "metric", "100"}, []string{"route", "del", "10.78.0.0/16", "metric", "100"}, false},
		{"bird route in a big table", []string{"route", "add", "10.79.0.0/24", "via", gw4, "dev", "d0", "proto", "12", "metric", "32", "table", "4000"}, []string{"route", "del", "10.79.0.0/24", "metric", "32", "table", "4000"}, false},
		// The controls: the same sort of route, where it matters.
		{"bird default v4", []string{"route", "add", "default", "via", gw4, "dev", "d0", "proto", "12", "metric", "32"}, []string{"route", "del", "default", "metric", "32"}, true},
		{"bird default v6", []string{"route", "add", "default", "via", gw6, "dev", "d0", "proto", "12", "metric", "1024"}, []string{"route", "del", "default", "via", gw6, "metric", "1024"}, true},
		{"bird takes a configured v4 key", []string{"route", "add", "198.51.100.0/24", "via", gw4, "dev", "d0", "proto", "12", "metric", "20"}, []string{"route", "del", "198.51.100.0/24", "metric", "20"}, true},
		{"bird takes a configured v6 key", []string{"route", "add", "2001:db8:100::/48", "via", gw6, "dev", "d0", "proto", "12", "metric", "1024"}, []string{"route", "del", "2001:db8:100::/48", "metric", "1024"}, true},
		{"bird takes an owned v6 key", []string{"route", "add", "2001:db8:200::/48", "via", gw6, "dev", "d0", "proto", "12", "metric", "1024"}, []string{"route", "del", "2001:db8:200::/48", "metric", "1024"}, true},
		{"bird takes a managed table's key", []string{"route", "add", "203.0.113.0/25", "via", gw4, "dev", "d0", "proto", "12", "metric", "1000", "table", "300"}, []string{"route", "del", "203.0.113.0/25", "metric", "1000", "table", "300"}, true},
		{"somebody's static v4 route", []string{"route", "add", "10.80.0.0/24", "via", gw4, "dev", "d0", "proto", "static", "metric", "32"}, []string{"route", "del", "10.80.0.0/24", "metric", "32"}, true},
		{"somebody's static v6 route", []string{"route", "add", "2001:db8:8000::/48", "via", gw6, "dev", "d0", "proto", "static", "metric", "1024"}, []string{"route", "del", "2001:db8:8000::/48", "metric", "1024"}, true},
	} {
		if seen := got(func() { ip(c.args...) }); seen != c.want {
			t.Errorf("%s: add: event reached the watcher = %v, want %v", c.name, seen, c.want)
		}
		if seen := got(func() { ip(c.del...) }); seen != c.want {
			t.Errorf("%s: delete: event reached the watcher = %v, want %v", c.name, seen, c.want)
		}
	}
}
