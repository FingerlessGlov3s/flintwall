package netdev

import (
	"fmt"
	"testing"
)

// A full apply of N routes looks each route up by key, as Apply does per op, through the
// resolver it builds once for the plan.
func benchRoutes(n int) *RoutesDesired {
	d := &RoutesDesired{}
	for i := 0; i < n; i++ {
		d.Routes = append(d.Routes, RouteSpec{Key: fmt.Sprintf("10.%d.%d.0/24 table 254 metric 20", i>>8&255, i&255)})
	}
	return d
}

func benchLookup(b *testing.B, n int) {
	d := benchRoutes(n)
	keys := make([]string, n)
	for i := range keys {
		keys[i] = d.Routes[i].Key
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs := newResolver(d, &RouteWorld{})
		for _, k := range keys {
			if rs.route(k) == nil {
				b.Fatal("missing")
			}
		}
	}
}

func BenchmarkRouteLookup1k(b *testing.B)  { benchLookup(b, 1000) }
func BenchmarkRouteLookup10k(b *testing.B) { benchLookup(b, 10000) }
func BenchmarkRouteLookup60k(b *testing.B) { benchLookup(b, 60000) }

// The lookup answers as a scan of the slice does: the first of a key, a pointer into the slice,
// and nil for a key that isn't there.
func TestResolverRouteFindsLikeAScan(t *testing.T) {
	d := &RoutesDesired{Routes: []RouteSpec{{Key: "a", Metric: 1}, {Key: "b", Metric: 2}, {Key: "a", Metric: 3}}}
	rs := newResolver(d, &RouteWorld{})
	for _, k := range []string{"a", "b", "c", ""} {
		var want *RouteSpec
		for i := range d.Routes {
			if d.Routes[i].Key == k {
				want = &d.Routes[i]
				break
			}
		}
		if got := rs.route(k); got != want {
			t.Errorf("%q: %v, want %v", k, got, want)
		}
	}
}
