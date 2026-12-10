package netdev

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// These are the pure parts of routing, on any OS. What they do to a real kernel is in test/net.

func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func a(s string) netip.Addr   { return netip.MustParseAddr(s) }

func emptyWorld() *RouteWorld {
	return &RouteWorld{Links: map[string]bool{"wan": true, "down": false}, Local: map[netip.Addr]bool{a("192.0.2.1"): true},
		Connected: []Connected{{Prefix: p("198.51.100.0/24"), Iface: "wan"}, {Prefix: p("2001:db8:1::/64"), Iface: "wan"}},
		Checks:    map[string]string{"good": "up", "bad": "down"}}
}

func spec(dst string, metric uint32, scope, target int, hops ...HopSpec) RouteSpec {
	return RouteSpec{Key: routeKey(254, p(dst), metric), Table: 254, Dst: p(dst), Metric: metric, Type: "unicast", Hops: hops, Scope: scope, TargetScope: target, Proto: protoStatic, Kind: "static"}
}

func hop(addr, dev string, checks ...string) HopSpec {
	h := HopSpec{Dev: dev, Weight: 1, Checks: checks}
	if addr != "" {
		h.Addr = a(addr)
	}
	return h
}

func TestResolverReasons(t *testing.T) {
	d := &RoutesDesired{Routes: []RouteSpec{
		spec("192.0.2.0/24", 1000, 30, 10, hop("198.51.100.1", "")),                  // connected
		spec("203.0.113.0/24", 1000, 30, 10, hop("", "wan")),                         // an interface
		spec("203.0.113.1/32", 1000, 30, 10, hop("198.51.100.1", "wan")),             // a named interface
		spec("203.0.113.2/32", 1000, 30, 10, hop("198.51.100.1", "nosuch")),          // missing
		spec("203.0.113.3/32", 1000, 30, 10, hop("", "down")),                        // down
		spec("203.0.113.4/32", 1000, 30, 10, hop("198.18.0.1", "")),                  // nothing reaches it
		spec("203.0.113.5/32", 1000, 30, 10, hop("198.18.0.1", "wan")),               // not on that link
		spec("203.0.113.6/32", 1000, 30, 10, hop("fe80::1", "wan")),                  // a link-local is always on the link
		spec("203.0.113.7/32", 1000, 30, 10, hop("198.51.100.1", "", "bad")),         // a check down
		spec("203.0.113.8/32", 1000, 30, 10, hop("198.51.100.1", "", "good")),        // a check up
		spec("203.0.113.9/32", 1000, 30, 10, hop("198.51.100.1", "", "good", "bad")), // both have to be up
	}}
	want := map[string]string{"203.0.113.2/32": "interface-missing", "203.0.113.3/32": "interface-down", "203.0.113.4/32": "gateway-unresolved",
		"203.0.113.5/32": "gateway-unresolved", "203.0.113.7/32": "check-failed", "203.0.113.9/32": "check-failed"}
	rs := newResolver(d, emptyWorld())
	for i := range d.Routes {
		r := &d.Routes[i]
		res := rs.resolve(r)
		if res.Reason != want[r.Dst.String()] {
			t.Errorf("%s: %q, not %q", r.Dst, res.Reason, want[r.Dst.String()])
		}
		if res.Reason == "" && len(res.Hops) != 1 {
			t.Errorf("%s: no reason, and %d hops", r.Dst, len(res.Hops))
		}
	}
	// A plain gateway takes its interface from the connected prefix.
	if h := rs.resolve(&d.Routes[0]).Hops[0]; h.Dev != "wan" || h.Gw != a("198.51.100.1") {
		t.Errorf("%+v", h)
	}
	// A pref-src that isn't local: the route waits. One that is, doesn't.
	src := spec("192.0.2.128/25", 1000, 30, 10, hop("198.51.100.1", ""))
	src.PrefSrc = a("192.0.2.9")
	if got := rs.resolve(&src).Reason; got != "pref-src-not-local" {
		t.Errorf("%q", got)
	}
	src.PrefSrc = a("192.0.2.1")
	if got := rs.resolve(&src).Reason; got != "" {
		t.Errorf("%q", got)
	}
	// Withheld by the config beats anything the world says.
	w := spec("192.0.2.128/25", 1000, 30, 10, hop("198.51.100.1", ""))
	w.Withheld = "filtered"
	if got := rs.resolve(&w).Reason; got != "filtered" {
		t.Errorf("%q", got)
	}
	// A multipath route keeps what it can, and reports nothing while it has one.
	m := spec("192.0.2.128/25", 1000, 30, 10, hop("198.51.100.1", ""), hop("198.51.100.2", "nosuch"))
	res := rs.resolve(&m)
	if res.Reason != "" || len(res.Hops) != 1 || res.Hops[0].Gw != a("198.51.100.1") {
		t.Errorf("%+v", res)
	}
	// A plain gateway whose address is on a known interface that's gone says so: that's the reason.
	gone := &RoutesDesired{Connected: []Connected{{Prefix: p("192.0.2.0/24"), Iface: "nosuch"}, {Prefix: p("192.0.3.0/24"), Iface: "down"}}}
	gone.Routes = []RouteSpec{spec("203.0.113.0/24", 1000, 30, 10, hop("192.0.2.1", "")), spec("203.0.114.0/24", 1000, 30, 10, hop("192.0.3.1", ""))}
	rs = newResolver(gone, emptyWorld())
	if got := rs.resolve(&gone.Routes[0]).Reason; got != "interface-missing" {
		t.Errorf("%q", got)
	}
	if got := rs.resolve(&gone.Routes[1]).Reason; got != "interface-down" {
		t.Errorf("%q", got)
	}
}

func TestRecursion(t *testing.T) {
	far := spec("192.0.2.10/32", 1000, 10, 10, hop("198.51.100.1", ""))
	top := spec("203.0.113.0/24", 1000, 30, 11, hop("192.0.2.10", ""))
	d := &RoutesDesired{Routes: []RouteSpec{far, top}}
	rs := newResolver(d, emptyWorld())
	res := rs.resolve(&d.Routes[1])
	if res.Reason != "" || res.Hops[0].Gw != a("198.51.100.1") || res.Hops[0].Dev != "wan" {
		t.Fatalf("%+v", res)
	}
	if len(res.Chain) != 1 || res.Chain[0] != far.Key {
		t.Errorf("chain: %v", res.Chain)
	}
	// Scope: a route above target-scope can't carry it.
	d.Routes[1].TargetScope = 9
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[1]).Reason; got != "gateway-unresolved" {
		t.Errorf("%q", got)
	}
	d.Routes[1].TargetScope = 11
	// The carrier's check going down takes this with it.
	d.Routes[0].Hops[0].Checks = []string{"bad"}
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[1]).Reason; got != "gateway-unresolved" {
		t.Errorf("%q", got)
	}
	d.Routes[0].Hops[0].Checks = nil
	// Longest prefix first, and the lowest distance among equals.
	wide := spec("192.0.2.0/24", 1000, 10, 10, hop("198.51.100.99", ""))
	low := spec("192.0.2.10/32", 500, 10, 10, hop("198.51.100.50", ""))
	d = &RoutesDesired{Routes: []RouteSpec{wide, far, low, top}}
	res = newResolver(d, emptyWorld()).resolve(&d.Routes[3])
	if res.Hops[0].Gw != a("198.51.100.50") {
		t.Errorf("%+v", res)
	}
	// A loop.
	one := spec("192.0.2.20/32", 1000, 10, 10, hop("192.0.2.21", ""))
	two := spec("192.0.2.21/32", 1000, 10, 10, hop("192.0.2.20", ""))
	d = &RoutesDesired{Routes: []RouteSpec{one, two}}
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[0]).Reason; got != "recursion-limit" {
		t.Errorf("a loop: %q", got)
	}
	// A route resolving through itself.
	self := spec("0.0.0.0/0", 1000, 10, 10, hop("203.0.113.1", ""))
	d = &RoutesDesired{Routes: []RouteSpec{self}}
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[0]).Reason; got != "recursion-limit" {
		t.Errorf("itself: %q", got)
	}
	// Depth: a chain of 8 routes resolves, and of 9 doesn't.
	chain := func(n int) *RoutesDesired {
		out := &RoutesDesired{}
		for i := 0; i < n; i++ {
			gw := netip.AddrFrom4([4]byte{192, 0, 2, byte(101 + i)}).String()
			if i == n-1 {
				gw = "198.51.100.1"
			}
			dst := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)}), 32).String()
			out.Routes = append(out.Routes, spec(dst, 1000, 10, 10, hop(gw, "")))
		}
		return out
	}
	d = chain(8)
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[0]).Reason; got != "" {
		t.Errorf("a chain of 8: %q", got)
	}
	d = chain(9)
	if got := newResolver(d, emptyWorld()).resolve(&d.Routes[0]).Reason; got != "recursion-limit" {
		t.Errorf("a chain of 9: %q", got)
	}
}

func actualWith(routes ...KernelRoute) *RoutesActual {
	a := &RoutesActual{Routes: map[string]KernelRoute{}, World: emptyWorld(), Owned: map[string]bool{}, Names: tablesFile(&RoutesDesired{})}
	for _, r := range routes {
		r.Key = routeKey(r.Table, r.Dst, r.Metric)
		a.Routes[r.Key] = r
		a.Owned[r.Key] = true
	}
	return a
}

func kernelOf(dst string, gw, dev string) KernelRoute {
	r := KernelRoute{Table: 254, Dst: p(dst), Metric: 1000, Type: "unicast", Proto: protoStatic, Hops: []KernelHop{{Dev: dev, Weight: 1}}}
	if gw != "" {
		r.Hops[0].Gw = a(gw)
	} else if p(dst).Addr().Is4() {
		r.Scope = scopeLink
	}
	return r
}

func kinds(ops []recon.Op) []string {
	out := make([]string, 0, len(ops))
	for _, o := range ops {
		out = append(out, o.Kind)
	}
	return out
}

func TestRoutePlan(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	d := &RoutesDesired{Routes: []RouteSpec{spec("192.0.2.0/24", 1000, 30, 10, hop("198.51.100.1", ""))}}
	// Nothing to do when it's right.
	a := actualWith(kernelOf("192.0.2.0/24", "198.51.100.1", "wan"))
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("no change, and %v", kinds(ops))
	}
	// A nil actual is a full apply: everything, with nothing about the kernel assumed.
	full := s.Plan(d, nil)
	if !slices.Contains(kinds(full), "ensure") || len(full) != 3 || full[0].Object != d.Routes[0].Key {
		t.Errorf("a full apply: %v", kinds(full))
	}
	// Each of what can be different, as one replace.
	for name, got := range map[string]KernelRoute{
		"gateway": kernelOf("192.0.2.0/24", "198.51.100.2", "wan"),
		"protocol": func() KernelRoute {
			r := kernelOf("192.0.2.0/24", "198.51.100.1", "wan")
			r.Proto = protoBoot
			return r
		}(),
		"mtu": func() KernelRoute { r := kernelOf("192.0.2.0/24", "198.51.100.1", "wan"); r.MTU = 1400; return r }(),
		"pref-src": func() KernelRoute {
			r := kernelOf("192.0.2.0/24", "198.51.100.1", "wan")
			r.PrefSrc = a2("192.0.2.1")
			return r
		}(),
	} {
		ops := s.Plan(d, actualWith(got))
		if len(ops) != 1 || ops[0].Kind != "update" || !strings.Contains(ops[0].Detail, name) || ops[0].Impact != schema.Live {
			t.Errorf("%s: %+v", name, ops)
		}
	}
	// Missing: made again, and said to be lost.
	empty := actualWith()
	empty.Owned[d.Routes[0].Key] = true
	ops := s.Plan(d, empty)
	if len(ops) != 1 || ops[0].Kind != "create" || !ops[0].Data.(routeAction).Lost {
		t.Errorf("%+v", ops)
	}
	// In the kernel as asked, not on record: taken on, with no write.
	adopt := actualWith(kernelOf("192.0.2.0/24", "198.51.100.1", "wan"))
	adopt.Owned = map[string]bool{}
	if ops := s.Plan(d, adopt); len(ops) != 1 || ops[0].Kind != "adopt" {
		t.Errorf("%+v", ops)
	}
	// Someone else's on our key, and different: a conflict, never an overwrite.
	theirs := actualWith(kernelOf("192.0.2.0/24", "198.51.100.2", "wan"))
	theirs.Owned = map[string]bool{}
	if ops := s.Plan(d, theirs); len(ops) != 1 || ops[0].Kind != "conflict" {
		t.Errorf("%+v", ops)
	}
	// It can't be installed any more, so it's withdrawn, in the reverse pass.
	cant := actualWith(kernelOf("192.0.2.0/24", "198.51.100.1", "wan"))
	cant.World.Connected = nil
	ops = s.Plan(d, cant)
	if len(ops) != 1 || ops[0].Kind != "withdraw" || !ops[0].Remove || ops[0].Detail != "gateway-unresolved" {
		t.Errorf("%+v", ops)
	}
	// On record and not wanted: removed if it's there, forgotten if not, and never someone else's.
	extra := actualWith(kernelOf("192.0.2.0/24", "198.51.100.1", "wan"), kernelOf("203.0.113.0/24", "198.51.100.1", "wan"))
	extra.Owned["10.0.0.0/8 table 254 metric 1000"] = true
	other := kernelOf("198.18.0.0/16", "198.51.100.1", "wan")
	other.Key = routeKey(254, p("198.18.0.0/16"), 1000)
	extra.Routes[other.Key] = other
	got := map[string]string{}
	for _, o := range s.Plan(d, extra) {
		got[o.Object] = o.Kind
		if !o.Remove {
			t.Errorf("%+v isn't in the reverse pass", o)
		}
	}
	if got["203.0.113.0/24 table 254 metric 1000"] != "remove" || got["10.0.0.0/8 table 254 metric 1000"] != "forget" || got[other.Key] != "" {
		t.Errorf("%v", got)
	}
}

func a2(s string) netip.Addr { return a(s) }

// Link-scope routes are lost with their interface, so they're planned in the same pass. A route
// with an interface that's on its way can be planned on, and its gateway too.
func TestRoutePlanAcrossARecreate(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	d := &RoutesDesired{Routes: []RouteSpec{
		spec("192.0.2.0/24", 1000, 30, 10, hop("", "wan")),
		spec("203.0.113.0/24", 1000, 30, 10, hop("198.51.100.1", "")),
		spec("198.18.0.0/16", 1000, 30, 10, hop("", "other")),
	}, Connected: []Connected{{Prefix: p("198.51.100.0/24"), Iface: "wan"}}}
	a := actualWith(kernelOf("192.0.2.0/24", "", "wan"), kernelOf("203.0.113.0/24", "198.51.100.1", "wan"), kernelOf("198.18.0.0/16", "", "other"))
	a.World.Links["other"] = true
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("settled, and %+v", ops)
	}
	after := s.Without(a, []string{"iface:wan", "new:wan"}).(*RoutesActual)
	ops := s.Plan(d, after)
	if len(ops) != 2 {
		t.Fatalf("both routes on it are remade, and nothing else: %+v", ops)
	}
	for _, op := range ops {
		if op.Kind != "create" || op.Scope != "iface:wan" && !strings.Contains(op.Object, "203.0.113") {
			t.Errorf("%+v", op)
		}
	}
	// The interface going for good: nothing can be made, and there's nothing to withdraw.
	gone := s.Without(a, []string{"iface:wan"}).(*RoutesActual)
	if ops := s.Plan(d, gone); len(ops) != 0 {
		t.Errorf("with its interface gone: %+v", ops)
	}
	// The real thing, through the framework: the Destroys and Makes refs reach it, and the op says why.
	spec := LinkSpec{Name: "wan", Up: true}
	if !slices.ContainsFunc(destroysOn(spec.Name), func(r recon.Ref) bool { return r.Subsystem == "routes" && r.Object == "iface:wan" }) {
		t.Errorf("recreating a link doesn't say it takes routes: %v", destroysOn(spec.Name))
	}
	if !slices.ContainsFunc(appearsOn(spec.Name), func(r recon.Ref) bool { return r.Subsystem == "routes" && r.Object == "new:wan" }) {
		t.Errorf("a new link doesn't say routes can go on it: %v", appearsOn(spec.Name))
	}
}

func TestProjectionLetsARouteComeWithItsAddress(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	d := &RoutesDesired{Routes: []RouteSpec{spec("192.0.2.0/24", 1000, 30, 10, hop("203.0.113.1", ""))},
		Connected: []Connected{{Prefix: p("203.0.113.0/24"), Iface: "wan"}}}
	ops := s.Plan(d, actualWith())
	if len(ops) != 1 || ops[0].Kind != "create" {
		t.Fatalf("a route whose gateway comes with an address in this commit: %+v", ops)
	}
	// Verify doesn't believe the projection: it's only what's in the kernel by then.
	if got := verifyRoutes(d, actualWith()); len(got) != 1 || got[0].MustHold || got[0].Got != "gateway-unresolved" {
		t.Errorf("%+v", got)
	}
}

func TestVerifyRoutes(t *testing.T) {
	r := spec("192.0.2.0/24", 1000, 30, 10, hop("198.51.100.1", ""))
	term := RouteSpec{Key: routeKey(1000, p("0.0.0.0/0"), terminalMetric), Table: 1000, Dst: p("0.0.0.0/0"), Metric: terminalMetric, Type: "blackhole", Proto: protoManaged, Kind: "terminal"}
	d := &RoutesDesired{Routes: []RouteSpec{r, term}}
	// A terminal missing fails the commit, even if nothing was on record, as it's what fails closed.
	got := verifyRoutes(d, actualWith(kernelOf("192.0.2.0/24", "198.51.100.1", "wan")))
	if len(got) != 1 || !got[0].MustHold || got[0].Object != term.Key {
		t.Errorf("%+v", got)
	}
	// A route on record that isn't there, when it could be, fails too.
	a := actualWith()
	a.Owned[r.Key] = true
	got = verifyRoutes(&RoutesDesired{Routes: []RouteSpec{r}}, a)
	if len(got) != 1 || !got[0].MustHold {
		t.Errorf("%+v", got)
	}
	// A runtime owner's route on record, gone with its interface as a PPP client the commit
	// restarted went, isn't the commit's failure: its owner puts it back with the new session.
	dyn := r
	dyn.Dynamic = true
	got = verifyRoutes(&RoutesDesired{Routes: []RouteSpec{dyn}}, a)
	if len(got) != 1 || got[0].MustHold || got[0].Got != "removed-externally" {
		t.Errorf("a dynamic route missing: %+v", got)
	}
	// One that became possible after the plan was made isn't this commit's failure.
	got = verifyRoutes(&RoutesDesired{Routes: []RouteSpec{r}}, actualWith())
	if len(got) != 1 || got[0].MustHold {
		t.Errorf("%+v", got)
	}
	// One that's there, and wrong, is.
	got = verifyRoutes(&RoutesDesired{Routes: []RouteSpec{r}}, actualWith(kernelOf("192.0.2.0/24", "198.51.100.2", "wan")))
	if len(got) != 1 || !got[0].MustHold || got[0].Field != "gateway" {
		t.Errorf("%+v", got)
	}
}

func TestAssignPrefs(t *testing.T) {
	prev := map[string]int{}
	ids := []string{"a", "b", "c"}
	got := assignPrefs(ids, prev, 2000, 32000)
	if got["a"] != 2016 || got["b"] != 2032 || got["c"] != 2048 {
		t.Fatalf("%v", got)
	}
	// In the same order, nothing moves.
	again := assignPrefs(ids, got, 2000, 32000)
	for k, v := range got {
		if again[k] != v {
			t.Errorf("%s moved: %d to %d", k, v, again[k])
		}
	}
	// Inserting takes the middle of the gap, and nothing else moves.
	ins := assignPrefs([]string{"a", "x", "b", "c"}, got, 2000, 32000)
	if ins["x"] != 2024 || ins["a"] != 2016 || ins["b"] != 2032 || ins["c"] != 2048 {
		t.Errorf("%v", ins)
	}
	// Moving one changes that one alone, whichever way.
	mv := assignPrefs([]string{"b", "c", "a"}, got, 2000, 32000)
	if mv["b"] != 2032 || mv["c"] != 2048 || mv["a"] <= 2048 {
		t.Errorf("moving the first to the end: %v", mv)
	}
	mv = assignPrefs([]string{"c", "a", "b"}, got, 2000, 32000)
	if mv["a"] != 2016 || mv["b"] != 2032 || mv["c"] >= 2016 || mv["c"] <= 2000 {
		t.Errorf("moving the last to the front: %v", mv)
	}
	// Removing changes nobody, and a number stays in the map for a rollback to find.
	rm := assignPrefs([]string{"a", "c"}, got, 2000, 32000)
	if rm["a"] != 2016 || rm["c"] != 2048 {
		t.Errorf("%v", rm)
	}
	// A preference outside this band is for another band's rule, and isn't kept.
	moved := assignPrefs([]string{"a"}, map[string]int{"a": 700}, 2000, 32000)
	if moved["a"] != 2016 {
		t.Errorf("%v", moved)
	}
	// With no gap left, everything is respaced, in order. Nothing is ever given the same number.
	tight := map[string]int{"a": 2016, "b": 2017}
	out := assignPrefs([]string{"a", "x", "b"}, tight, 2000, 32000)
	if !(out["a"] < out["x"] && out["x"] < out["b"]) {
		t.Errorf("after running out of gaps: %v", out)
	}
	// Rising, whatever comes: a fuzz of small lists.
	for seed := 0; seed < 200; seed++ {
		list := []string{}
		pr := map[string]int{}
		for i := 0; i < 8; i++ {
			name := string(rune('a' + (seed*7+i*3)%12))
			if !slices.Contains(list, name) {
				list = append(list, name)
			}
			if (seed+i)%3 == 0 {
				pr[name] = 2000 + (seed*13+i*17)%60
			}
		}
		res := assignPrefs(list, pr, 2000, 32000)
		for i := 1; i < len(list); i++ {
			if res[list[i-1]] >= res[list[i]] {
				t.Fatalf("not rising: %v with %v gave %v", list, pr, res)
			}
		}
	}
}

func TestAssignFixed(t *testing.T) {
	got, err := assignFixed("t", []string{"a", "b"}, 3, map[string]int{}, 1, 99)
	if err != nil || got["a"] != 1 || got["b"] != 4 {
		t.Fatalf("%v %v", got, err)
	}
	// A number given out is kept, and one still on record stays taken.
	got, err = assignFixed("t", []string{"b", "c"}, 3, map[string]int{"a": 1, "b": 4}, 1, 99)
	if err != nil || got["b"] != 4 || got["c"] != 7 {
		t.Errorf("%v %v", got, err)
	}
	// Full is refused, rather than letting a rule run after what it has to beat.
	if _, err := assignFixed("t", []string{"a", "b"}, 3, map[string]int{}, 1, 3); err == nil {
		t.Errorf("out of room, and no error")
	}
	// An owner that's gone gives way, but only when there's no other room.
	got, err = assignFixed("t", []string{"c"}, 3, map[string]int{"gone": 1}, 1, 3)
	if err != nil || got["c"] != 1 {
		t.Errorf("a number whose owner has gone: %v %v", got, err)
	}
}

func TestRuleKeySeesEverything(t *testing.T) {
	base := RuleSpec{Family: 4, Pref: 2016, Action: frToTable, Table: 1000, Suppress: -1}
	seen := map[string]bool{base.Key(): true}
	for name, change := range map[string]func(*RuleSpec){
		"pref":     func(r *RuleSpec) { r.Pref = 2032 },
		"family":   func(r *RuleSpec) { r.Family = 6 },
		"action":   func(r *RuleSpec) { r.Action = frBlackhole },
		"table":    func(r *RuleSpec) { r.Table = 1001 },
		"src":      func(r *RuleSpec) { r.Src = p("192.0.2.0/24") },
		"dst":      func(r *RuleSpec) { r.Dst = p("192.0.2.0/24") },
		"iif":      func(r *RuleSpec) { r.IIF = "a" },
		"oif":      func(r *RuleSpec) { r.OIF = "a" },
		"mark":     func(r *RuleSpec) { r.HasMark, r.Mark, r.Mask = true, 1, 2 },
		"proto":    func(r *RuleSpec) { r.IPProto = 6 },
		"sport":    func(r *RuleSpec) { r.SPort = "1" },
		"dport":    func(r *RuleSpec) { r.DPort = "1" },
		"uid":      func(r *RuleSpec) { r.UID = "1-2" },
		"tos":      func(r *RuleSpec) { r.TOS = 4 },
		"suppress": func(r *RuleSpec) { r.Suppress = 0 },
	} {
		r := base
		change(&r)
		if seen[r.Key()] {
			t.Errorf("%s doesn't change the key: %s", name, r.Key())
		}
		seen[r.Key()] = true
	}
}

// The state machine, step by step.
func TestStateMachine(t *testing.T) {
	now := time.Unix(1000, 0)
	mk := func(init string) *checkRun {
		return &checkRun{spec: CheckSpec{Fail: 3, Recover: 2, Window: 4, Initial: init}, state: "unknown"}
	}
	ok := ProbeResult{OK: true, Latency: 10 * time.Millisecond, At: now}
	bad := ProbeResult{Err: "timeout", At: now}
	r := mk("down")
	if r.effective() != "down" {
		t.Errorf("starts as told")
	}
	if r.observe(ok) || r.effective() != "down" {
		t.Errorf("one success of two isn't up")
	}
	if !r.observe(ok) || r.effective() != "up" {
		t.Errorf("two successes are up, and that's a change")
	}
	r.observe(bad)
	r.observe(bad)
	if r.effective() != "up" {
		t.Errorf("two failures of three isn't down")
	}
	r.observe(ok) // and a success in between starts the count again
	r.observe(bad)
	r.observe(bad)
	if r.effective() != "up" || r.t(0).fails != 2 {
		t.Errorf("the count starts again after a success: %+v", r)
	}
	if !r.observe(bad) || r.effective() != "down" || r.state != "down" {
		t.Errorf("three in a row is down: %+v", r)
	}
	r.observe(ok)
	if r.effective() != "down" {
		t.Errorf("one success of two isn't up")
	}
	r.observe(bad)
	if r.t(0).oks != 0 {
		t.Errorf("a failure starts the successes again")
	}
	// initial-state=up: in until it's proved otherwise, and only the failures take it out.
	r = mk("up")
	if r.effective() != "up" {
		t.Errorf("starts up")
	}
	r.observe(bad)
	r.observe(bad)
	if r.effective() != "up" {
		t.Errorf("not yet")
	}
	if !r.observe(bad) || r.effective() != "down" {
		t.Errorf("down at the threshold")
	}
	// The window is what loss comes from, and only the last so many.
	m := &checkManager{runs: map[string]*checkRun{"c": mk("down")}, now: func() time.Time { return now }}
	c := m.runs["c"]
	for _, x := range []ProbeResult{bad, bad, bad, bad, ok, ok, bad, ok} {
		c.observe(x)
	}
	st := m.statusOf("c")
	if st["loss"] != 25 || c.t(0).sent != 8 || c.t(0).received != 3 || c.t(0).failed != 5 {
		t.Errorf("loss over a window of 4: %v, %+v", st, c)
	}
}

// A commit that changes nothing about a check leaves it alone. Moving its thresholds keeps what it
// knows, and moving its path doesn't. A worker reports a change through notify, or says nothing.
func TestChecksNotify(t *testing.T) {
	m := newCheckManager(time.Now)
	results := make(chan ProbeResult, 8)
	m.probe = func(ctx context.Context, s CheckSpec) ProbeResult {
		select {
		case r := <-results:
			return r
		case <-ctx.Done():
			return ProbeResult{}
		}
	}
	events := make(chan [3]string, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.start(ctx, func(what, event, detail string) { events <- [3]string{what, event, detail} })
	base := CheckSpec{ID: "c", Name: "up1", Type: "icmp", Target: "192.0.2.1", Interval: time.Millisecond, Fail: 1, Recover: 1, Window: 2, Initial: "down", Event: true}
	m.configure(map[string]CheckSpec{"c": base})
	if got := m.running(map[string]CheckSpec{"c": base}); len(got) != 0 {
		t.Errorf("a probe started before its path was there: %v", got)
	}
	m.launchAll()
	if m.states()["c"] != "down" {
		t.Errorf("starts down")
	}
	results <- ProbeResult{OK: true}
	select {
	case e := <-events:
		if e[1] != "routing.check.state" || !strings.Contains(e[2], "up1 is up") {
			t.Errorf("%v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	if m.states()["c"] != "up" {
		t.Errorf("up")
	}
	// event=no: it still reaches the watcher, as routes depend on it, but not the bus.
	quiet := base
	quiet.Event = false
	quiet.Recover = 5
	m.configure(map[string]CheckSpec{"c": quiet})
	m.launchAll()
	if m.states()["c"] != "up" {
		t.Errorf("moving a threshold forgot what it knew")
	}
	results <- ProbeResult{Err: "timeout"}
	select {
	case e := <-events:
		if e[1] != "" {
			t.Errorf("event=no put it on the bus: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no word of the change")
	}
	// A new path is something else: it starts as it's told.
	moved := quiet
	moved.Target = "192.0.2.2"
	moved.Initial = "up"
	m.configure(map[string]CheckSpec{"c": moved})
	m.launchAll()
	if m.states()["c"] != "up" {
		t.Errorf("a new path starts as it's told")
	}
	if st := m.statusOf("c"); st["state"] != "unknown" {
		t.Errorf("what it knew was about the old path: %v", st)
	}
	// Stopped: no probes, and it stays as it was.
	stopped := moved
	stopped.Stopped = true
	m.configure(map[string]CheckSpec{"c": stopped})
	if m.states()["c"] != "up" {
		t.Errorf("stopped keeps its state")
	}
	m.configure(map[string]CheckSpec{})
	if _, ok := m.states()["c"]; ok {
		t.Errorf("a row gone leaves nothing")
	}
}

func TestReturnPathIsOnlyForMoreThanOne(t *testing.T) {
	k := &Kernel{}
	k.IgnoreLiveDefaults() // this kernel has no record to keep, and the machine's own default routes are not the test's
	s := &Routes{k: k}
	rules := &Rules{k: k}
	k.init()
	_ = rules
	build := func(defaults ...string) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i, dev := range defaults {
				id := string(rune('A' + i))
				b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000"+id, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%" + dev}}))
			}
		})
	}
	one := build("wan1")
	if got := returnInterfaces(one.Config, nil); len(got) != 0 {
		t.Errorf("one WAN: %v", got)
	}
	if got := s.IDsNeeded(one.Config); len(got) != 0 {
		t.Errorf("one WAN needs numbers: %v", got)
	}
	two := build("wan1", "wan2")
	if got := returnInterfaces(two.Config, nil); len(got) != 2 {
		t.Errorf("two WANs: %v", got)
	}
	need := s.IDsNeeded(two.Config)
	if len(need[schema.PoolTable]) != 4 || len(need[schema.PoolRoutingMark]) != 2 {
		t.Errorf("a table per interface per family, and a mark per interface: %v", need)
	}
	// What a router advertises counts as much as a row does.
	if got := returnInterfaces(one.Config, dynamicDefaults{"wan3": {6: a("fe80::1")}}); len(got) != 2 {
		t.Errorf("with an advertised default: %v", got)
	}
	// One interface twice isn't two.
	if got := returnInterfaces(one.Config, dynamicDefaults{"wan1": {6: a("fe80::1")}}); len(got) != 0 {
		t.Errorf("one interface with two defaults: %v", got)
	}
	// With no number yet, an interface is left for the next pass, rather than half compiled.
	if got := k.ReturnSpecs(two); len(got) != 0 {
		t.Errorf("no numbers: %+v", got)
	}
}

// A PPP client's add-default-route is a default route on its interface, as return-path=auto counts
// them, though the route itself is a dynamic row only while the session is up. The multi-WAN lab
// found the L2TP backup's inbound connections answered by WAN1 without this (T-MWAN-3).
func TestReturnPathCountsAPPPClientsDefault(t *testing.T) {
	k := &Kernel{}
	k.IgnoreLiveDefaults()
	k.init()
	s := &Routes{k: k}
	build := func(path string, client map[string]any) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000A", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%wan1"}}))
			if client != nil {
				b.Put(path, row(t, o[path], "01J0000000000000000000000B", client))
			}
		})
	}
	for _, c := range []struct {
		path, name string
		fields     map[string]any
		want       int
	}{
		{"/interface/l2tp-client", "an L2TP client's IPv4 default", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u", "add-default-route": true}, 2},
		{"/interface/l2tp-client", "an L2TP client's IPv6 default", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u", "add-default-route6": true}, 2},
		{"/interface/pppoe-client", "a PPPoE client's IPv4 default", map[string]any{"name": "ppp0", "interface": "wan2", "user": "u", "add-default-route": true}, 2},
		// The controls: a client with no default, and one disabled, don't count.
		{"/interface/l2tp-client", "an L2TP client with no default", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u"}, 0},
		{"/interface/l2tp-client", "a disabled L2TP client", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u", "add-default-route": true, "disabled": true}, 0},
	} {
		e := build(c.path, c.fields)
		got := returnInterfaces(e.Config, nil)
		if len(got) != c.want {
			t.Errorf("%s beside a static default: pinned %v, wanted %d", c.name, got, c.want)
		}
		if need := s.IDsNeeded(e.Config); len(need[schema.PoolTable]) != 2*c.want {
			t.Errorf("%s: numbers %v", c.name, need)
		}
	}
}

// A pinned PPP session's return table follows the session: its default by the session's own
// dynamic row, and its subnets, come and go with it, so a commit that restarts the session isn't
// undone when they're briefly missing at verify. The peer's multi-WAN case found that revert
// (T-MWAN-7). The control: a WAN's static row and its subnet are must-hold as before.
func TestReturnTableFollowsAPPPSession(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000A", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%wan1"}}))
		dyn := schema.NewRow("ppp-01J0000000000000000000000B-v4", "l2tp-client:l2tp0")
		for f, v := range map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"l2tp0"}, "distance": 2} {
			val, err := o["/ip/route"].Field(f).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			dyn = dyn.With(f, val)
		}
		b.Put("/ip/route", dyn)
	})
	k := &Kernel{OwnedElsewhere: func(n string) bool { return n == "l2tp0" }}
	k.init()
	s := &Routes{k: k}
	d := &RoutesDesired{
		Return:    []ReturnSpec{{Iface: "wan1", Table4: 1000, Table6: 1001}, {Iface: "l2tp0", Table4: 1002, Table6: 1003}},
		Connected: []Connected{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Iface: "wan1"}, {Prefix: netip.MustParsePrefix("198.51.100.65/32"), Iface: "l2tp0"}},
	}
	s.addReturnTables(d, e)
	seen := 0
	for _, r := range d.Routes {
		if r.Kind != "return" || r.Table != 1000 && r.Table != 1002 {
			continue
		}
		seen++
		if want := r.Table == 1002; r.Dynamic != want {
			t.Errorf("table %d, %s by %+v: dynamic %v, wanted %v", r.Table, r.Dst, r.Hops, r.Dynamic, want)
		}
	}
	if seen != 4 {
		t.Errorf("%d return routes, wanted a default and a subnet in each IPv4 table: %+v", seen, d.Routes)
	}
}

// A default another writer put in main counts for return-path=auto as a row does: a router
// advertisement's, a DHCP client's and BIRD's. BIRD's was left out, so a static default on WAN2 and
// BGP's on WAN1 pinned nothing (T-MWAN-5). The controls: another table, another destination, and
// the box's own static and PPP routes, which count by their rows.
func TestLearnedDefaults(t *testing.T) {
	def4, def6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	hop := []KernelHop{{Dev: "wan1"}}
	for _, c := range []struct {
		name string
		r    KernelRoute
		want bool
	}{
		{"a router advertisement's", KernelRoute{Table: tableMain, Dst: def6, Proto: protoRA, Hops: hop}, true},
		{"a DHCP client's", KernelRoute{Table: tableMain, Dst: def4, Proto: protoDHCP, Hops: hop}, true},
		{"BGP's, by BIRD", KernelRoute{Table: tableMain, Dst: def4, Proto: protoBird, Hops: hop}, true},
		{"BGP's on IPv6", KernelRoute{Table: tableMain, Dst: def6, Proto: protoBird, Hops: hop}, true},
		{"BIRD's in another table", KernelRoute{Table: 1000, Dst: def4, Proto: protoBird, Hops: hop}, false},
		{"BIRD's to a prefix", KernelRoute{Table: tableMain, Dst: netip.MustParsePrefix("192.0.2.0/24"), Proto: protoBird, Hops: hop}, false},
		{"a static row's", KernelRoute{Table: tableMain, Dst: def4, Proto: protoStatic, Hops: hop}, false},
		{"a PPP client's", KernelRoute{Table: tableMain, Dst: def4, Proto: protoPPP, Hops: hop}, false},
		{"one with no interface", KernelRoute{Table: tableMain, Dst: def4, Proto: protoBird}, false},
	} {
		if got := learnedDefault(&c.r); got != c.want {
			t.Errorf("%s: %v, wanted %v", c.name, got, c.want)
		}
	}
}

// A gateway list with check-gateway: only a gateway with an address has anything to probe, so an
// interface beside one isn't held out by a check that doesn't exist.
func TestCheckGatewayOnAMixedList(t *testing.T) {
	const id = "01J0000000000000000000000A"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/route", row(t, o["/ip/route"], id, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1", "wan2"}, "check-gateway": "icmp"}))
	})
	k := &Kernel{}
	k.init()
	k.checks = newCheckManager(time.Now)
	d, err := (&Routes{k: k}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	spec := d.(*RoutesDesired).Routes[0]
	if len(spec.Hops[0].Checks) != 1 || len(spec.Hops[1].Checks) != 0 {
		t.Errorf("%+v", spec.Hops)
	}
	checks, err := (&Checks{k: k}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	specs := checks.(ChecksDesired).Specs
	if len(specs) != 1 || specs[spec.Hops[0].Checks[0]].Target != "198.51.100.1" {
		t.Errorf("%+v", specs)
	}
}

// IPv4's link-local range is an ordinary prefix to the kernel, unlike IPv6's.
func TestOnlyIPv6LinkLocalIsAlwaysOnTheLink(t *testing.T) {
	d := &RoutesDesired{Routes: []RouteSpec{spec("192.0.2.0/24", 1000, 30, 10, hop("169.254.1.1", "wan")), spec("2001:db8:9::/48", 1000, 30, 10, hop("fe80::1", "wan"))}}
	rs := newResolver(d, emptyWorld())
	if got := rs.resolve(&d.Routes[0]).Reason; got != "gateway-unresolved" {
		t.Errorf("169.254.1.1 with no connected prefix: %q", got)
	}
	if got := rs.resolve(&d.Routes[1]).Reason; got != "" {
		t.Errorf("fe80::1: %q", got)
	}
}

func TestOneSpellingOfARange(t *testing.T) {
	for in, want := range map[string]string{"80": "80", "80-80": "80", "0080": "80", "1000-2000": "1000-2000", "": ""} {
		if got := canonRange(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := canonUIDs("01-02"); got != "1-2" {
		t.Errorf("%q", got)
	}
}

// A hand-set number on a table the allocator then gives out is refused at compile, rather than a
// managed default landing in someone's table.
func TestTableNumbersCantCollide(t *testing.T) {
	const rowID = "01J0000000000000000000000B"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/routing/table", row(t, o["/routing/table"], rowID, map[string]any{"name": "mine", "table-id": 1000}))
		b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000A", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%wan1"}}))
		b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000C", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.2%wan2"}, "distance": 2}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{
		schema.PoolTable:       {returnOwner("wan1", 4): 1000, returnOwner("wan1", 6): 1001, returnOwner("wan2", 4): 1002, returnOwner("wan2", 6): 1003},
		schema.PoolRoutingMark: {"return:wan1": 1, "return:wan2": 2},
		schema.PoolReturn:      {"return:wan1": 1, "return:wan2": 2},
	}
	k := &Kernel{}
	k.init()
	if _, err := (&Routes{k: k}).Desired(e); err == nil || !strings.Contains(err.Error(), "1000") {
		t.Errorf("no refusal: %v", err)
	}
	// The same with the hand-set number elsewhere compiles, and is what the test is sensitive to.
	e2 := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/routing/table", row(t, o["/routing/table"], rowID, map[string]any{"name": "mine", "table-id": 900}))
		b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000A", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%wan1"}}))
		b.Put("/ip/route", row(t, o["/ip/route"], "01J0000000000000000000000C", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.2%wan2"}, "distance": 2}))
	})
	e2.IDs = e.IDs
	if _, err := (&Routes{k: k}).Desired(e2); err != nil {
		t.Errorf("the near miss: %v", err)
	}
}

// A service on a routing rule is a kernel rule for each protocol and port range, on each family, and a
// dynamic row follows set-ports (A-115). Expected values are the built-ins' ports in firewall.md.
func TestRuleServicesAreOneKernelRuleEach(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/firewall/service-list", row(t, o["/firewall/service-list"], "01J0000000000000000000000S", map[string]any{"name": "dyn", "protocol": []any{"udp"}, "owner": "addon:x"}))
		// A-172: a service's own source ports.
		b.Put("/firewall/service-list", row(t, o["/firewall/service-list"], "01J0000000000000000000000T", map[string]any{"name": "peer", "protocol": []any{"udp"}, "dst-port": []any{"123"}, "src-port": []any{"100-200"}}))
		b.Put("/firewall/service-list", row(t, o["/firewall/service-list"], "01J0000000000000000000000U", map[string]any{"name": "back", "protocol": []any{"udp"}, "dst-port": []any{"150-300"}, "src-port": []any{"123"}}))
	})
	get := func(fields map[string]any) func(string) schema.Value {
		r := row(t, e.Registry.Object("/routing/rule"), "01J0000000000000000000000R", fields)
		return r.Get
	}
	parts := func(fields map[string]any, fam int, ports func(string) ([]string, bool)) []string {
		var out []string
		for _, p := range serviceRuleParts(e.Config, get(fields), fam, ports) {
			out = append(out, fmt.Sprintf("%d %s %s", p.proto, p.dport, p.sport))
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		fields map[string]any
		fam    int
		want   []string
	}{
		{map[string]any{"dst-service": []any{"https"}}, 4, []string{"6 443 "}},
		{map[string]any{"dst-service": []any{"dns"}}, 6, []string{"17 53 ", "6 53 "}},
		{map[string]any{"src-service": []any{"dns"}}, 4, []string{"17  53", "6  53"}},
		{map[string]any{"dst-service": []any{"dhcp"}}, 4, []string{"17 67-68 "}},
		{map[string]any{"dst-service": []any{"gre", "https"}}, 4, []string{"47  ", "6 443 "}},
		// Both: only what shares a protocol, as a packet has one.
		{map[string]any{"dst-service": []any{"https"}, "src-service": []any{"dns"}}, 4, []string{"6 443 53"}},
		// A dynamic row with no ports yet is nothing, never its whole protocol.
		{map[string]any{"dst-service": []any{"dyn"}}, 4, nil},
		// A service's own source ports are the source port on dst-service, and the destination port on
		// src-service. With both services, each port is what the two share, and nothing if they share none.
		{map[string]any{"dst-service": []any{"peer"}}, 4, []string{"17 123 100-200"}},
		{map[string]any{"src-service": []any{"peer"}}, 6, []string{"17 100-200 123"}},
		{map[string]any{"dst-service": []any{"peer"}, "src-service": []any{"back"}}, 4, []string{"17 123 150-200"}},
		{map[string]any{"dst-service": []any{"peer"}, "src-service": []any{"dns"}}, 4, nil},
	} {
		if got := parts(c.fields, c.fam, nil); !slices.Equal(got, c.want) {
			t.Errorf("%v on IPv%d: %q, wanted %q", c.fields, c.fam, got, c.want)
		}
	}
	set := func(n string) ([]string, bool) {
		if n == "dyn" {
			return []string{"31000", "32000-32010"}, true
		}
		return nil, false
	}
	if got := parts(map[string]any{"dst-service": []any{"dyn"}}, 6, set); !slices.Equal(got, []string{"17 31000 ", "17 32000-32010 "}) {
		t.Errorf("after set-ports: %q", got)
	}
}

// A-40's bands, at the edge of each: the last that fits goes in its band, and one more is refused,
// naming which limit. The numbers are the decision's, not the code's constants.
func TestPreferenceBandsHoldTheirLimits(t *testing.T) {
	owners := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("o%05d", i)
		}
		return out
	}
	for _, c := range []struct {
		what     string
		size     int
		lo, hi   int
		fits     int
		mustName string
	}{
		{"health checks with a private path", 3, 1, 999, 333, "health checks"},
		{"interfaces whose replies go back the way they came", 2, 1000, 1999, 500, "replies"},
		{"routed prefixes leaving by their WAN", 2, 2000, 7999, 3000, "routed prefixes"},
	} {
		got, err := assignFixed(c.what, owners(c.fits), c.size, map[string]int{}, c.lo, c.hi)
		if err != nil {
			t.Errorf("%s: %d should fit: %v", c.what, c.fits, err)
		}
		for o, p := range got {
			if p < c.lo || p+c.size-1 > c.hi {
				t.Errorf("%s: %s is at %d, outside %d to %d", c.what, o, p, c.lo, c.hi)
			}
		}
		if _, err := assignFixed(c.what, owners(c.fits+1), c.size, map[string]int{}, c.lo, c.hi); err == nil || !strings.Contains(err.Error(), c.mustName) {
			t.Errorf("%s: one past the limit: %v", c.what, err)
		}
	}
	// The operator's rules, through Desired: before-vrf=yes in 8001 to 9999, the rest in 10001 to 32000.
	rules := func(n int, before bool) *schema.Effective {
		return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i := 0; i < n; i++ {
				r := row(t, o["/routing/rule"], fmt.Sprintf("01J%023d", i), map[string]any{"action": "blackhole", "before-vrf": before})
				r.Pos = fmt.Sprintf("%08d", i)
				b.Put("/routing/rule", r)
			}
		})
	}
	s := &Rules{k: &Kernel{}}
	for _, c := range []struct {
		before   bool
		fits     int
		lo, hi   int
		mustName string
	}{{true, 1999, 8001, 9999, "before-vrf"}, {false, 22000, 10001, 32000, "routing rules"}} {
		d, err := s.Desired(rules(c.fits, c.before))
		if err != nil {
			t.Fatalf("before-vrf=%v: %d should fit: %v", c.before, c.fits, err)
		}
		seen := map[int]bool{}
		for _, r := range d.(*RulesDesired).Rules {
			if r.Pref < c.lo || r.Pref > c.hi || seen[r.Pref*10+r.Family] {
				t.Fatalf("before-vrf=%v: a rule at %d, outside %d to %d or sharing a number", c.before, r.Pref, c.lo, c.hi)
			}
			seen[r.Pref*10+r.Family] = true
		}
		if _, err := s.Desired(rules(c.fits+1, c.before)); err == nil || !strings.Contains(err.Error(), c.mustName) {
			t.Errorf("before-vrf=%v: one past the limit: %v", c.before, err)
		}
	}
}
