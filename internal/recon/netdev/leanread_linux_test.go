//go:build linux

package netdev

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testenv"
)

// passCtx is a reconcile pass's context, as commit.Reconcile marks it, carrying these routes.
func passCtx(d *RoutesDesired) context.Context {
	return recon.WithPass(context.Background(), recon.States{"routes": d})
}

// A-1360: the lean read is taken only in a pass that carries the routes it wants, and once the core
// has looked at the kernel since it started. Every other case reads the whole table, never nothing.
func TestLeanKeepFallsBackToTheFullRead(t *testing.T) {
	k := &Kernel{}
	k.init()
	s := &Routes{k: k}
	d := &RoutesDesired{Routes: []RouteSpec{spec("198.51.100.0/24", 20, 30, 10, hop("192.0.2.1", ""))}}
	if s.leanKeep(passCtx(d)) != nil {
		t.Error("before the first Verify, the lean read was taken: the event filter is open then, and so is the read")
	}
	k.routeEv.setManaged(d.Routes, nil)
	for name, ctx := range map[string]context.Context{
		"a commit's read (no pass)":       context.Background(),
		"a pass with no states":           recon.WithPass(context.Background(), nil),
		"a pass with no routes in it":     recon.WithPass(context.Background(), recon.States{"links": nil}),
		"a pass whose routes are nil":     recon.WithPass(context.Background(), recon.States{"routes": (*RoutesDesired)(nil)}),
		"a pass whose routes aren't ours": recon.WithPass(context.Background(), recon.States{"routes": &RulesDesired{}}),
	} {
		if s.leanKeep(ctx) != nil {
			t.Errorf("%s: the lean read was taken", name)
		}
	}
	// The control: the same kernel, in a pass that carries its routes, reads lean.
	if s.leanKeep(passCtx(d)) == nil {
		t.Error("a pass carrying its routes, after a Verify, should read lean")
	}
}

// The lean read keeps what a pass reads, in both families: what the pass wants and the record holds,
// whoever wrote it now; every route another daemon didn't write; defaults and terminals. It leaves out
// the rest of what BIRD, a router advertisement or a DHCP client wrote, and the local table. The
// expected answers are written out here, not built by the code under test.
func TestLeanKeepKeepsWhatAPassReads(t *testing.T) {
	k := &Kernel{}
	k.init()
	k.st.Routes["2001:db8:200::/48 table 254 metric 1024"] = true // owned, not wanted any more
	k.st.Routes["192.0.2.128/25 table 254 metric 20"] = true
	s := &Routes{k: k}
	d := &RoutesDesired{Routes: []RouteSpec{
		spec("198.51.100.0/24", 20, 30, 10, hop("192.0.2.1", "")),
		spec("2001:db8:100::/48", 1024, 30, 10, hop("2001:db8:ffff::1", "")),
	}}
	k.routeEv.setManaged(nil, nil) // a Verify has run; its set is not what the lean read goes by
	keep := s.leanKeep(passCtx(d))
	if keep == nil {
		t.Fatal("no lean read")
	}
	gw4, gw6 := a("192.0.2.1"), a("2001:db8:ffff::1")
	for _, c := range []struct {
		name string
		r    synth
		want bool
	}{
		{"bird v4 nobody's", synth{table: 254, proto: protoBird, dst: pfx("10.64.1.0/24"), metric: 32, gw: gw4}, false},
		{"bird v6 nobody's", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:5000::/48"), metric: 1024, gw: gw6}, false},
		{"ra v6 nobody's", synth{table: 254, proto: protoRA, dst: pfx("2001:db8:6000::/64"), metric: 1024, gw: gw6}, false},
		{"dhcp v4 nobody's", synth{table: 254, proto: protoDHCP, dst: pfx("10.65.0.0/16"), metric: 100, gw: gw4}, false},
		{"local table, v4", synth{table: 255, proto: protoKernel, dst: pfx("192.0.2.5/32"), typ: 2}, false},
		{"local table, v6", synth{table: 255, proto: protoKernel, dst: pfx("2001:db8:ffff::5/128"), typ: 2}, false},
		// What the pass reads.
		{"bird at a wanted v4 key", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 20, gw: gw4}, true},
		{"bird at a wanted v6 key", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:100::/48"), metric: 1024, gw: gw6}, true},
		{"bird at a key only the record holds, v6", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:200::/48"), metric: 1024, gw: gw6}, true},
		{"dhcp at a key only the record holds, v4", synth{table: 254, proto: protoDHCP, dst: pfx("192.0.2.128/25"), metric: 20, gw: gw4}, true},
		{"bird default v4", synth{table: 254, proto: protoBird, dst: pfx("0.0.0.0/0"), metric: 32, gw: gw4}, true},
		{"ra default v6", synth{table: 254, proto: protoRA, dst: pfx("::/0"), metric: 1024, gw: gw6}, true},
		{"bird terminal", synth{table: 300, proto: protoBird, dst: pfx("10.64.3.0/24"), metric: terminalMetric}, true},
		{"somebody's static v4, which Foreign shows", synth{table: 254, proto: protoStatic, dst: pfx("10.64.1.0/24"), metric: 32, gw: gw4}, true},
		{"somebody's boot v6, which Foreign shows", synth{table: 254, proto: protoBoot, dst: pfx("2001:db8:5000::/48"), metric: 1024, gw: gw6}, true},
		{"connected v4", synth{table: 254, proto: protoKernel, dst: pfx("192.0.2.0/24")}, true},
		{"connected v6", synth{table: 254, proto: protoKernel, dst: pfx("2001:db8:ffff::/64"), metric: 256}, true},
		// Near misses of the wanted keys.
		{"wanted v4 prefix, another metric", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 21, gw: gw4}, false},
		{"wanted v6 prefix, another table", synth{table: 100, proto: protoBird, dst: pfx("2001:db8:100::/48"), metric: 1024, gw: gw6}, false},
	} {
		if got := keep(c.r.bytes()); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.want)
		}
	}
	// A message it can't read is kept.
	if !keep([]byte{2, 24}) {
		t.Error("a short message must be kept")
	}
}

// inOwnNetns runs the test again in a network namespace of its own, as root, and says whether it
// did: the caller then returns, with this run's result the other's. In that run (FLINTWALL_OWN_NETNS
// is set) it says false and the test goes on. Whether this process is in the box's namespace can't be
// told from /proc/self: another test may have moved a thread. Not root, it skips: the kernel tests
// are for the lab VMs, and the break checks run them there as root.
func inOwnNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("FLINTWALL_OWN_NETNS") == "1" {
		return false
	}
	testenv.NeedRoot(t, "and makes a network namespace of its own")
	cmd := exec.Command("unshare", "-n", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "FLINTWALL_ROUTECHURN_LAB=1", "FLINTWALL_OWN_NETNS=1")
	out, err := cmd.CombinedOutput()
	t.Logf("in a namespace of its own:\n%s", out)
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("%s failed in its own namespace: %v", t.Name(), err)
	}
	return true
}

// kernelHas reads the kernel with iproute2, not with the code under test.
func kernelHas(t *testing.T, fam, dst, metric string) bool {
	t.Helper()
	out, err := exec.Command("ip", fam, "route", "show", "table", "main", "exact", dst).CombinedOutput()
	if err != nil {
		t.Fatalf("ip route show: %v: %s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "metric "+metric+" ") || strings.HasSuffix(strings.TrimSpace(l), "metric "+metric) {
			return true
		}
	}
	return false
}

// A-1360 on a real kernel, both families: a pass's lean read leaves out the table nobody here wants,
// still sees a foreign route appear, still refuses to overwrite another daemon's route at a wanted
// key, and puts back an owned route removed behind its back. Each has its control: the full read
// sees the whole table, Foreign is empty before the foreign routes come, a free key is created, and
// the routes are planned for nothing while they are there.
func TestLeanReadOnTheKernel(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "d0").Run()
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "10.255.0.1/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "d0").Run() })
	// BIRD's table: 4,000 IPv4 and 1,000 IPv6 routes nobody here wants.
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		b.WriteString(fmt.Sprintf("route add 10.%d.%d.0/24 via", 1+i>>8, i&0xff) + " 10.255.0.2 dev d0 proto bird metric 32\n")
	}
	for i := 0; i < 1000; i++ {
		b.WriteString(fmt.Sprintf("route add 2001:db8:%x::/48 via", 0x1000+i) + " 2001:db8:ffff::2 dev d0 proto bird metric 1024\n")
	}
	f := t.TempDir() + "/table"
	if err := os.WriteFile(f, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ip("-batch", f)

	k, s, _ := freshKernel(t, t.TempDir())
	d := &RoutesDesired{Routes: []RouteSpec{
		spec("198.51.100.0/24", 20, 30, 10, hop("10.255.0.2", "")),
		spec("2001:db8:100::/48", 1024, 30, 10, hop("2001:db8:ffff::2", "")),
	}}
	ctx := passCtx(d)
	count := func(a *RoutesActual, proto uint8) int {
		n := 0
		for _, r := range a.Routes {
			if r.Proto == proto {
				n++
			}
		}
		return n
	}
	read := func(ctx context.Context) *RoutesActual {
		t.Helper()
		got, err := s.Actual(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return got.(*RoutesActual)
	}
	// Before the first Verify a pass reads everything.
	if a := read(ctx); a.Lean || count(a, protoBird) != 5000 {
		t.Fatalf("before the first Verify: lean %v, %d of BIRD's 5000 routes read; want the full read", a.Lean, count(a, protoBird))
	}
	if _, err := s.verifyRead(context.Background()); err != nil {
		t.Fatal(err)
	}
	k.routeEv.setManaged(d.Routes, nil)
	// Install what's wanted, from the full read, as a commit does.
	full := read(context.Background())
	if full.Lean || count(full, protoBird) != 5000 {
		t.Fatalf("the full read: lean %v, %d BIRD routes, want 5000", full.Lean, count(full, protoBird))
	}
	if err := s.Apply(context.Background(), s.Plan(d, full)); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"-4", "198.51.100.0/24", "20"}, {"-6", "2001:db8:100::/48", "1024"}} {
		if !kernelHas(t, c[0], c[1], c[2]) {
			t.Fatalf("%s %s not installed", c[0], c[1])
		}
	}

	// The lean read: none of BIRD's table, all of what the pass needs.
	leanBefore := k.routeEv.leanReads.Load()
	a := read(ctx)
	if !a.Lean || k.routeEv.leanReads.Load() != leanBefore+1 {
		t.Fatalf("a pass after a Verify didn't read lean: lean %v, lean reads %d to %d", a.Lean, leanBefore, k.routeEv.leanReads.Load())
	}
	if n := count(a, protoBird); n != 0 {
		t.Errorf("the lean read holds %d of BIRD's routes nobody wants, want 0", n)
	}
	for _, key := range []string{"198.51.100.0/24 table 254 metric 20", "2001:db8:100::/48 table 254 metric 1024"} {
		if _, ok := a.Routes[key]; !ok || !a.Owned[key] {
			t.Errorf("the lean read lacks the owned route %s", key)
		}
	}
	if !slices.ContainsFunc(a.World.Connected, func(c Connected) bool { return c.Iface == "d0" && c.Prefix == pfx("10.255.0.0/24") }) ||
		!slices.ContainsFunc(a.World.Connected, func(c Connected) bool { return c.Iface == "d0" && c.Prefix == pfx("2001:db8:ffff::/64") }) {
		t.Errorf("the lean read lacks a connected route: %v", a.World.Connected)
	}
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("with everything in place, the lean read planned %v", kinds(ops))
	}

	// A foreign route appears, in each family: the lean read's Foreign shows it.
	foreign := func() []string {
		k.verified.Store(nil)
		var out []string
		for _, dr := range s.Foreign(ctx, d) {
			out = append(out, dr.Object)
		}
		return out
	}
	if f := foreign(); len(f) != 0 {
		t.Fatalf("Foreign before any foreign route: %v", f)
	}
	ip("route", "add", "10.80.0.0/24", "via", "10.255.0.2", "dev", "d0", "proto", "static", "metric", "32")
	ip("-6", "route", "add", "2001:db8:8000::/48", "via", "2001:db8:ffff::2", "dev", "d0", "proto", "boot", "metric", "1024")
	f2 := foreign()
	for _, want := range []string{"route 10.80.0.0/24 table 254 metric 32", "route 2001:db8:8000::/48 table 254 metric 1024"} {
		if !slices.Contains(f2, want) {
			t.Errorf("the lean read's Foreign missed %s: %v", want, f2)
		}
	}

	// BIRD holds a wanted key, in each family: the plan refuses, as from the full read. The control
	// is a free key, which is created.
	d2 := &RoutesDesired{Routes: append(slices.Clone(d.Routes),
		spec("203.0.113.0/24", 20, 30, 10, hop("10.255.0.2", "")),
		spec("2001:db8:300::/48", 1024, 30, 10, hop("2001:db8:ffff::2", "")),
		spec("203.0.113.128/25", 20, 30, 10, hop("10.255.0.2", "")),
		spec("2001:db8:301::/48", 1024, 30, 10, hop("2001:db8:ffff::2", "")),
	)}
	ip("route", "add", "203.0.113.0/24", "via", "10.255.0.2", "dev", "d0", "proto", "bird", "metric", "20")
	ip("-6", "route", "add", "2001:db8:300::/48", "via", "2001:db8:ffff::2", "dev", "d0", "proto", "bird", "metric", "1024")
	byKey := map[string]string{}
	for _, op := range s.Plan(d2, read(passCtx(d2))) {
		byKey[op.Object] = op.Kind
	}
	for key, want := range map[string]string{
		"203.0.113.0/24 table 254 metric 20": "conflict", "2001:db8:300::/48 table 254 metric 1024": "conflict",
		"203.0.113.128/25 table 254 metric 20": "create", "2001:db8:301::/48 table 254 metric 1024": "create",
	} {
		if byKey[key] != want {
			t.Errorf("%s: planned %q from the lean read, want %q", key, byKey[key], want)
		}
	}

	// An owned route removed behind our back, in each family: the lean pass puts it back.
	ip("route", "del", "198.51.100.0/24", "metric", "20")
	ip("-6", "route", "del", "2001:db8:100::/48", "metric", "1024")
	ops := s.Plan(d, read(ctx))
	if got := kinds(ops); !slices.Equal(got, []string{"create", "create"}) {
		t.Fatalf("after the owned routes were removed, the lean read planned %v, want two creates", got)
	}
	if err := s.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"-4", "198.51.100.0/24", "20"}, {"-6", "2001:db8:100::/48", "1024"}} {
		if !kernelHas(t, c[0], c[1], c[2]) {
			t.Errorf("%s %s was not put back by the lean pass", c[0], c[1])
		}
	}
}

// A-1696: an interface on record as a learned WAN, its defaults gone, stops being one when accept_ra is
// written to 0, and the next read sees that at once, not the read from before the write that A-1658
// lets stand: the watcher's pass after the commit that wrote it has to see it. The WAN is learned
// from both families (a DHCPv4 client's default and a router's IPv6 one); the control is the read
// after the defaults go, which keeps it, with only its blackhole, while accept_ra is on.
func TestAcceptRAOffUnpinsALearnedWANAtOnce(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "d0").Run()
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "10.255.0.1/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "d0").Run() })
	if err := writeSysctl("ipv6/conf/d0/accept_ra", "2"); err != nil {
		t.Fatal(err)
	}
	k, _, set := freshKernel(t, t.TempDir())
	ip("route", "add", "default", "via", "10.255.0.2", "dev", "d0", "proto", "dhcp", "metric", "32")
	ip("-6", "route", "add", "default", "via", "fe80::2", "dev", "d0", "proto", "ra", "metric", "1024")
	if _, ok := k.refreshDefaults(allNamed)["d0"]; !ok {
		t.Fatal("the learned defaults weren't read")
	}
	k.refreshDefaults(allNamed) // the first read put d0 on record, which a read reads again after
	// Its router goes: it holds, with only its blackhole (the control).
	ip("route", "del", "default", "metric", "32")
	ip("-6", "route", "del", "default", "metric", "1024")
	k.routeEv.seq.Add(1) // as the filter does for a default's event
	if d, ok := k.refreshDefaults(allNamed)["d0"]; !ok || len(d) != 0 {
		t.Fatalf("with its defaults gone and accept_ra on, d0 should stay a WAN with nothing to route by: %v", d)
	}
	// accept_ra goes to 0 through the subsystem a commit writes it with.
	var sif *SysctlIf
	for _, s := range set.Subsystems {
		if x, ok := s.(*SysctlIf); ok {
			sif = x
		}
	}
	if sif == nil {
		t.Fatal("no per-interface settings subsystem")
	}
	if err := sif.writeOne(sysctlAction{Do: "write", Iface: "d0", Writes: Values{"ipv6/conf/d0/accept_ra": "0"}}); err != nil {
		t.Fatal(err)
	}
	if v, _ := readSysctl("ipv6/conf/d0/accept_ra"); v != "0" {
		t.Fatalf("accept_ra is %q after the write", v)
	}
	if _, ok := k.refreshDefaults(allNamed)["d0"]; ok {
		t.Error("the read after accept_ra went to 0 still has d0 as a WAN: the read from before the write stood")
	}
	var on bool
	k.read(func(st *record) { on = st.LearnedWANs["d0"] })
	if on {
		t.Error("d0 is still on record as a learned WAN")
	}
}

// A-1658: a read of the learned defaults stands while nothing that could change it has happened, so
// the engine's every Running (the backup schedule's each second) isn't a dump of a full table. It is
// read again after an event the filter let through, and after defaultsMaxAge. Both families; the
// controls are the reads after each, which see the kernel as it is.
func TestDefaultsReadStandsUntilSomethingMoves(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "d0").Run()
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	ip("addr", "add", "10.255.0.1/24", "dev", "d0")
	ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "d0").Run() })
	k, _, _ := freshKernel(t, t.TempDir())
	ip("route", "add", "default", "via", "10.255.0.2", "dev", "d0", "proto", "bird", "metric", "32")
	ip("-6", "route", "add", "default", "via", "2001:db8:ffff::2", "dev", "d0", "proto", "bird", "metric", "1024")
	has := func(d dynamicDefaults, fam int) bool { return d["d0"] != nil && d["d0"][fam].IsValid() }
	if d := k.refreshDefaults(allNamed); !has(d, 4) || !has(d, 6) {
		t.Fatalf("the learned defaults weren't read: %v", d)
	}
	k.refreshDefaults(allNamed) // the first read put d0 on record as a WAN, which a read reads again after
	ip("route", "del", "default", "metric", "32")
	ip("-6", "route", "del", "default", "metric", "1024")
	if d := k.refreshDefaults(allNamed); !has(d, 4) || !has(d, 6) {
		t.Errorf("with nothing seen to move, the read was taken again: %v", d)
	}
	k.routeEv.seq.Add(1) // as the filter does for a default's event
	if d := k.refreshDefaults(allNamed); has(d, 4) || has(d, 6) {
		t.Errorf("after an event, the gone defaults are still read: %v", d)
	}
	// And by age alone.
	ip("route", "add", "default", "via", "10.255.0.2", "dev", "d0", "proto", "bird", "metric", "32")
	ip("-6", "route", "add", "default", "via", "2001:db8:ffff::2", "dev", "d0", "proto", "bird", "metric", "1024")
	if d := k.refreshDefaults(allNamed); has(d, 4) || has(d, 6) {
		t.Errorf("with nothing seen to move, the read was taken again: %v", d)
	}
	k.routeMu.Lock()
	k.defaultsAt = k.defaultsAt.Add(-defaultsMaxAge)
	k.routeMu.Unlock()
	if d := k.refreshDefaults(allNamed); !has(d, 4) || !has(d, 6) {
		t.Errorf("past its age, the read still stood: %v", d)
	}
	// Many callers at once after something moved: one dump, and each gets what it read.
	k.routeEv.seq.Add(1)
	before := k.defaultsDumps.Load()
	var wg sync.WaitGroup
	var wrong atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := k.refreshDefaults(allNamed); !has(d, 4) || !has(d, 6) {
				wrong.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := k.defaultsDumps.Load() - before; n != 1 || wrong.Load() != 0 {
		t.Errorf("20 callers at once: %d dumps, want 1; %d got no defaults", n, wrong.Load())
	}
}

func allNamed(string) bool { return true }

// An interface on record as a learned WAN whose link is gone stays while a row names it (a
// dead WAN holds its table) and goes when none does (the row removed, or the interface renamed).
// Both families learned it; the control is the named case, read the same way.
func TestGoneInterfaceNoRowNamesStopsBeingAWAN(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	for _, named := range []bool{true, false} {
		_ = exec.Command("ip", "link", "del", "d0").Run()
		ip("link", "set", "lo", "up")
		ip("link", "add", "d0", "type", "dummy")
		ip("link", "set", "d0", "up")
		ip("addr", "add", "10.255.0.1/24", "dev", "d0")
		ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
		k, _, _ := freshKernel(t, t.TempDir())
		ip("route", "add", "default", "via", "10.255.0.2", "dev", "d0", "proto", "dhcp", "metric", "32")
		ip("-6", "route", "add", "default", "via", "fe80::2", "dev", "d0", "proto", "ra", "metric", "1024")
		isNamed := func(string) bool { return named }
		if _, ok := k.refreshDefaults(isNamed)["d0"]; !ok {
			t.Fatal("the learned defaults weren't read")
		}
		k.refreshDefaults(isNamed) // on record now
		ip("link", "del", "d0")
		k.routeEv.seq.Add(1)
		_, still := k.refreshDefaults(isNamed)["d0"]
		var on bool
		k.read(func(st *record) { on = st.LearnedWANs["d0"] })
		if named && (!still || !on) {
			t.Errorf("named by a row: a dead WAN has to stay, read %v on record %v", still, on)
		}
		if !named && (still || on) {
			t.Errorf("named by no row: read %v on record %v", still, on)
		}
	}
}

// IDsNeeded is handed candidates (a dry run, a validation, a view), and a candidate that
// leaves out a dead WAN's row must not take the WAN off the record while the running config names it.
// Both families learned it. The control is the same candidate once the running config has dropped the
// row too: then the WAN goes.
func TestACandidateWithoutTheRowDoesNotForgetADeadWAN(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	cfg := func(withRow bool) *schema.Config {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			if withRow {
				b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], "01J0000000000000000000000A", map[string]any{"name": "d0"}))
			}
		})
		return e.Config
	}
	for _, running := range []bool{true, false} {
		_ = exec.Command("ip", "link", "del", "d0").Run()
		ip("link", "set", "lo", "up")
		ip("link", "add", "d0", "type", "dummy")
		ip("link", "set", "d0", "up")
		ip("addr", "add", "10.255.0.1/24", "dev", "d0")
		ip("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "d0", "nodad")
		k, s, _ := freshKernel(t, t.TempDir())
		onRecord := func() (on bool) {
			k.read(func(st *record) { on = st.LearnedWANs["d0"] })
			return
		}
		ip("route", "add", "default", "via", "10.255.0.2", "dev", "d0", "proto", "dhcp", "metric", "32")
		ip("-6", "route", "add", "default", "via", "fe80::2", "dev", "d0", "proto", "ra", "metric", "1024")
		s.IDsNeeded(cfg(true))
		s.IDsNeeded(cfg(true)) // on record now
		if !onRecord() {
			t.Fatal("setup: d0 is not on record as a learned WAN")
		}
		ip("link", "del", "d0")
		k.routeEv.seq.Add(1)
		k.RunningConfig = func() *schema.Config { return cfg(running) }
		s.IDsNeeded(cfg(false)) // a candidate that drops the row
		if running && !onRecord() {
			t.Error("a candidate that drops the row of a dead WAN took it off the record while the running config names it")
		}
		if !running && onRecord() {
			t.Error("the row is gone from the running config too, and the dead WAN is still on record")
		}
	}
}
