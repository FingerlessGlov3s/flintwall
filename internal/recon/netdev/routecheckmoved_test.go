package netdev

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// mergedCase is the lab's: a configured default by a gateway on lan, with a check, and a DHCP lease's default by a
// gateway on wan, at the same distance, so the kernel holds one route with a next hop for each.
type mergedCase struct {
	name               string
	dst                string
	checked, lease, xx string // the checked row's gateway (on lan), the lease's (on wan), and one no row names (on lan)
}

var mergedCases = []mergedCase{
	{"ipv4", "0.0.0.0/0", "203.0.113.1", "198.51.100.2", "203.0.113.99"},
	{"ipv6", "::/0", "2001:db8:2::1", "fe80::2", "2001:db8:2::99"},
}

func mergedWorld(check string) *RouteWorld {
	return &RouteWorld{Links: map[string]bool{"wan": true, "lan": true}, Local: map[netip.Addr]bool{}, Checks: map[string]string{"c1": check},
		Connected: []Connected{{Prefix: p("198.51.100.0/24"), Iface: "wan"}, {Prefix: p("203.0.113.0/24"), Iface: "lan"}, {Prefix: p("2001:db8:2::/64"), Iface: "lan"}}}
}

func (c mergedCase) spec(checks ...string) RouteSpec {
	return spec(c.dst, 1000, 30, 10, hop(c.checked, "lan", checks...), hop(c.lease, "wan"))
}

func (c mergedCase) kernel(hops ...KernelHop) KernelRoute {
	r := KernelRoute{Table: 254, Dst: p(c.dst), Metric: 1000, Type: "unicast", Proto: protoStatic, Hops: hops}
	r.Key = routeKey(r.Table, r.Dst, r.Metric)
	return r
}

func (c mergedCase) hopOf(gw, dev string) KernelHop { return KernelHop{Gw: a(gw), Dev: dev, Weight: 1} }

func mergedActual(w *RouteWorld, owned bool, routes ...KernelRoute) *RoutesActual {
	out := &RoutesActual{Routes: map[string]KernelRoute{}, World: w, Owned: map[string]bool{}, Names: tablesFile(&RoutesDesired{})}
	for _, r := range routes {
		out.Routes[r.Key] = r
		out.Owned[r.Key] = owned
	}
	return out
}

// A-5400, lab 8 finding 1. A commit that adds a check to a configured default whose kernel route it shares with a
// lease's default is not undone when the check changes state between the apply and the read-back: the kernel's route
// then has the checked row's hop out (the check came up after) or in (it went down after), which is the route as it
// was written, and the next pass moves it. It is reported, at info, never must-hold. Both families. The positive
// controls, each still must-hold: a hop no row names, a missing hop no check holds, and the same difference with no
// check on any hop.
func TestCheckThatMovedDuringTheApplyDoesNotUndoTheCommit(t *testing.T) {
	for _, c := range mergedCases {
		t.Run(c.name, func(t *testing.T) {
			s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
			d := &RoutesDesired{Routes: []RouteSpec{c.spec("c1")}}
			one := func(drift []recon.Drift) recon.Drift {
				t.Helper()
				if len(drift) != 1 {
					t.Fatalf("%d differences, want 1: %+v", len(drift), drift)
				}
				return drift[0]
			}
			// The check came up after the apply wrote the route without its hop.
			dr := one(verifyRoutes(d, mergedActual(mergedWorld("up"), true, c.kernel(c.hopOf(c.lease, "wan")))))
			if dr.MustHold || dr.Follows == "" {
				t.Errorf("check up since the apply: %+v, want reported and not must-hold", dr)
			}
			// The next pass puts the hop in, as the plan following the check.
			ops := s.Plan(d, mergedActual(mergedWorld("up"), true, c.kernel(c.hopOf(c.lease, "wan"))))
			if len(ops) != 1 || ops[0].Kind != "update" || ops[0].Follows == "" {
				t.Errorf("the next pass: %+v, want one update that follows the check", ops)
			}
			// The check went down after the apply wrote the route with its hop.
			dr = one(verifyRoutes(d, mergedActual(mergedWorld("down"), true, c.kernel(c.hopOf(c.checked, "lan"), c.hopOf(c.lease, "wan")))))
			if dr.MustHold || dr.Follows == "" {
				t.Errorf("check down since the apply: %+v, want reported and not must-hold", dr)
			}
			// And the route as wanted now is no difference at all.
			if got := verifyRoutes(d, mergedActual(mergedWorld("up"), true, c.kernel(c.hopOf(c.checked, "lan"), c.hopOf(c.lease, "wan")))); len(got) != 0 {
				t.Errorf("the route as wanted: %+v", got)
			}

			// Controls: each still undoes the commit.
			for _, k := range []struct {
				why   string
				d     *RoutesDesired
				w     string
				route KernelRoute
			}{
				{"a hop no row names", d, "up", c.kernel(c.hopOf(c.xx, "lan"), c.hopOf(c.lease, "wan"))},
				{"the hop no check holds is missing", d, "up", c.kernel(c.hopOf(c.checked, "lan"))},
				{"the hop no check holds is missing, check down", d, "down", c.kernel(c.hopOf(c.checked, "lan"))},
				{"no check on any hop", &RoutesDesired{Routes: []RouteSpec{c.spec()}}, "up", c.kernel(c.hopOf(c.lease, "wan"))},
			} {
				got := verifyRoutes(k.d, mergedActual(mergedWorld(k.w), true, k.route))
				must := false
				for _, x := range got {
					must = must || x.MustHold
					if x.Follows != "" {
						t.Errorf("control, %s: %+v follows a check", k.why, x)
					}
				}
				if !must {
					t.Errorf("control, %s: %+v, want a must-hold difference", k.why, got)
				}
				for _, op := range s.Plan(k.d, mergedActual(mergedWorld(k.w), true, k.route)) {
					if op.Follows != "" {
						t.Errorf("control, %s: the pass's %v follows a check", k.why, op)
					}
				}
			}
		})
	}
}

// A-5401, A-5405, lab 8 findings 1 and 5a. A route its check held out at the apply, which the check lets in before the read-back, is
// reported as following the check, and the pass that puts it in says the same, so neither is logged as drift. The
// control: a route on record that went missing is still must-hold drift, and the pass that puts it back follows
// nothing.
func TestRouteHeldOutByItsCheckFollowsIt(t *testing.T) {
	for _, c := range mergedCases {
		t.Run(c.name, func(t *testing.T) {
			s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
			d := &RoutesDesired{Routes: []RouteSpec{spec(c.dst, 1000, 30, 10, hop(c.checked, "lan", "c1"))}}
			got := verifyRoutes(d, mergedActual(mergedWorld("up"), false))
			if len(got) != 1 || got[0].MustHold || got[0].Follows == "" || strings.Contains(got[0].Got, "externally") {
				t.Errorf("held out at the apply, its check up now: %+v", got)
			}
			if ops := s.Plan(d, mergedActual(mergedWorld("up"), false)); len(ops) != 1 || ops[0].Kind != "create" || ops[0].Follows == "" {
				t.Errorf("the pass that puts it in: %+v", ops)
			}
			// The check going down takes it out, as the plan following the check too.
			down := mergedActual(mergedWorld("down"), true, c.kernel(c.hopOf(c.checked, "lan")))
			if ops := s.Plan(d, down); len(ops) != 1 || ops[0].Kind != "withdraw" || ops[0].Follows == "" {
				t.Errorf("the pass that takes it out: %+v", ops)
			}
			// Control: on record and gone.
			lost := mergedActual(mergedWorld("up"), false)
			lost.Owned[d.Routes[0].Key] = true
			got = verifyRoutes(d, lost)
			if len(got) != 1 || !got[0].MustHold || got[0].Follows != "" {
				t.Errorf("control, a route on record gone: %+v", got)
			}
			if ops := s.Plan(d, lost); len(ops) != 1 || ops[0].Follows != "" {
				t.Errorf("control, putting back a route on record: %+v", ops)
			}
		})
	}
}

// A-5427, lab 9 finding 2. A route whose check is down at the read-back after the apply (a check added with
// its gateway absent) is out of the kernel because of its check: reported, as the state the check gives, and
// following it, so the commit logs it at info and not as drift. Both families. The control: a route out
// for another reason the resolver gives (its interface is missing) still follows nothing.
func TestRouteOutByItsDownCheckIsNotDrift(t *testing.T) {
	for _, c := range mergedCases {
		t.Run(c.name, func(t *testing.T) {
			d := &RoutesDesired{Routes: []RouteSpec{spec(c.dst, 1000, 30, 10, hop(c.checked, "lan", "c1"))}}
			got := verifyRoutes(d, mergedActual(mergedWorld("down"), true))
			if len(got) != 1 || got[0].Got != "check-failed" || got[0].MustHold || got[0].Follows == "" {
				t.Errorf("out by its down check: %+v, want check-failed, following the check, not must-hold", got)
			}
			// Control: the same route with its interface gone.
			w := mergedWorld("up")
			w.Links = map[string]bool{"wan": true}
			got = verifyRoutes(d, mergedActual(w, true))
			if len(got) != 1 || got[0].Got == "check-failed" || got[0].Follows != "" {
				t.Errorf("control, interface missing: %+v, want a reason other than the check, following nothing", got)
			}
		})
	}
}
