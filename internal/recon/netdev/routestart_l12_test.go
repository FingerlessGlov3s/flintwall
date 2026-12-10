package netdev

import (
	"testing"
	"time"
)

// A-5492: after a reboot the first pass put each configured route in and logged it as drift
// ("drift: putting it back cause=start"). A route this daemon has not seen in the kernel since it started is
// the start-up following what it waited for, so the pass that puts it in follows the start. Both families,
// on record or not. The controls: a route seen since the start and gone is still drift; and with no record
// of what was seen (Seen nil) every missing route is drift, as before.
func TestAFirstInstallSinceTheStartIsNotDrift(t *testing.T) {
	for _, dst := range []string{"192.0.2.0/24", "2001:db8:5::/48"} {
		gw := "198.51.100.1"
		if dst != "192.0.2.0/24" {
			gw = "2001:db8:2::1"
		}
		d := &RoutesDesired{Routes: []RouteSpec{spec(dst, 1000, 30, 10, hop(gw, "wan"))}}
		key := d.Routes[0].Key
		w := &RouteWorld{Links: map[string]bool{"wan": true}, Connected: []Connected{{Prefix: p("198.51.100.0/24"), Iface: "wan"}, {Prefix: p("2001:db8:2::/64"), Iface: "wan"}}}
		s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
		for _, c := range []struct {
			name    string
			owned   bool
			seen    map[string]bool
			follows bool
		}{
			{"on record, not seen since the start (a reboot)", true, map[string]bool{}, true},
			{"not on record, not seen since the start", false, map[string]bool{}, true},
			{"on record, seen since the start and gone (control): drift", true, map[string]bool{key: true}, false},
			{"no record of what was seen (control): drift", true, nil, false},
		} {
			a := mergedActual(w, false)
			a.Owned[key] = c.owned
			a.Seen = c.seen
			ops := s.Plan(d, a)
			if len(ops) != 1 || ops[0].Kind != "create" {
				t.Fatalf("%s %s: ops %+v, want one create", dst, c.name, ops)
			}
			if got := ops[0].Follows != ""; got != c.follows {
				t.Errorf("%s %s: follows %q, want following=%v", dst, c.name, ops[0].Follows, c.follows)
			}
		}
	}
}

// What sawRoutes notes, seenRoutes gives back as a copy: never nil, and a change to the copy is not the
// record's.
func TestSeenRoutesIsACopy(t *testing.T) {
	k := &Kernel{}
	if got := k.seenRoutes(); got == nil || len(got) != 0 {
		t.Fatalf("before anything was seen: %v", got)
	}
	k.sawRoutes("a", "b")
	got := k.seenRoutes()
	got["c"] = true
	if again := k.seenRoutes(); len(again) != 2 || !again["a"] || !again["b"] || again["c"] {
		t.Errorf("seen %v, want a and b", again)
	}
}
