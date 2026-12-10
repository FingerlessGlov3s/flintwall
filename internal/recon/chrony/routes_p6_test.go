package chrony

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
)

// A source chronyd resolves itself is watched at the addresses chronyd holds for it, so a route
// that comes back for it runs onoffline though the probe addresses read the same before and after (a
// route of their own, or no default route at all). Both families, each with the literal-address control.
func TestNamedSourceRouteIsWatchedAtItsHeldAddress(t *testing.T) {
	for _, tc := range []struct{ name, held, probe string }{
		{"ipv4", "198.51.100.7", "192.0.2.1"},
		{"ipv6", "2001:db8:1::7", "2001:db8::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var onoffline int
			sourcesOut := "" // chronyd holds no address yet
			s := New(Options{Dir: t.TempDir(), Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				mu.Lock()
				defer mu.Unlock()
				a := strings.Join(args, " ")
				switch {
				case strings.HasSuffix(a, "onoffline"):
					onoffline++
					return []byte("200 OK\n"), nil
				case strings.HasSuffix(a, "-c -n sources"):
					return []byte(sourcesOut), nil
				}
				return nil, nil
			}})
			routed := map[string]bool{tc.probe: true} // a route of its own for the probe: constant throughout
			s.routeSig = func(addrs []netip.Addr, probes bool) string {
				var l []string
				for _, a := range addrs {
					l = append(l, a.String()+"="+map[bool]string{true: "via", false: "none"}[routed[a.String()]])
				}
				if probes {
					l = append(l, tc.probe+"="+map[bool]string{true: "via", false: "none"}[routed[tc.probe]])
				}
				sort.Strings(l)
				return strings.Join(l, ";")
			}
			const sources = "server time.example.net iburst\n"
			ctx := context.Background()
			s.checkRoutes(ctx, sources) // boot: the first pass runs it
			if onoffline != 1 {
				t.Fatalf("first pass: onoffline ran %d times", onoffline)
			}
			s.checkRoutes(ctx, sources) // nothing moved: control, it does not run again
			if onoffline != 1 {
				t.Fatalf("nothing moved: onoffline ran %d times", onoffline)
			}
			// The name resolves; chronyd holds the address, which has no route yet.
			sourcesOut = "^,?," + tc.held + ",0,6,0,0,0.0,0.0,0.0\n"
			s.checkRoutes(ctx, sources)
			after := onoffline
			s.checkRoutes(ctx, sources)
			if onoffline != after {
				t.Fatalf("held address, nothing moved: ran again")
			}
			// The route to the held address comes back; the probe is the same as before.
			routed[tc.held] = true
			s.checkRoutes(ctx, sources)
			if onoffline != after+1 {
				t.Fatalf("a route that came back for the held address was not seen: onoffline ran %d times, want %d", onoffline, after+1)
			}
		})
	}
}

// A link-local source keeps its zone, so the lookup is made for its own interface.
func TestSourceAddrsKeepsTheZone(t *testing.T) {
	a, _ := sourceAddrs("server fe80::7%eth1 iburst\n")
	if len(a) != 1 || a[0].Zone() != "eth1" {
		t.Fatalf("got %v", a)
	}
}

// NTP-FAMILY-FIRST-1: an address of the other family needs no lookup, so it is unresolved at once, where a
// name that has not been asked for is held back. Both families.
func TestWrongFamilyLiteralIsUnresolvedAtOnce(t *testing.T) {
	for _, tc := range []struct{ addr, fam string }{{"192.0.2.7", "ipv6"}, {"2001:db8::7", "ipv4"}} {
		s := New(Options{Dir: "/var/lib/flintwall/ntp"})
		e := effective(t, row{path: "/system/ntp/client/server", fields: map[string]any{"address": tc.addr, "family": tc.fam}})
		st, _ := s.Desired(e)
		if len(st.(State).Unresolved) != 1 || strings.Contains(st.(State).Sources, "not looked up yet") {
			t.Errorf("%s as %s: unresolved %v, sources %q", tc.addr, tc.fam, st.(State).Unresolved, st.(State).Sources)
		}
	}
}
