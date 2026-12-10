package netdev

import (
	"net/netip"
	"testing"
)

// A-788: an owned IPv4 route through an interface left with no IPv4 address went with that address,
// in the kernel: verify reports it, without undoing the commit. The controls: the same route missing
// while the interface keeps an IPv4 address undoes it, as does a missing terminal, and an IPv6 route.
func TestRouteLostWithLastAddressDoesntUndo(t *testing.T) {
	route := func(dst, dev string) RouteSpec {
		return RouteSpec{Key: dst + " table 1000 metric 1000", Table: 1000, Dst: netip.MustParsePrefix(dst), Metric: 1000, Type: "unicast",
			Hops: []HopSpec{{Dev: dev, Weight: 1}}, Kind: "static"}
	}
	v4, v6 := route("0.0.0.0/0", "vpn0"), route("::/0", "vpn0")
	terminal := RouteSpec{Key: "0.0.0.0/0 table 1000 metric 4294967295", Table: 1000, Dst: netip.MustParsePrefix("0.0.0.0/0"), Metric: terminalMetric, Type: "blackhole", Kind: "terminal"}
	d := &RoutesDesired{Routes: []RouteSpec{v4, v6, terminal}}
	must := func(conn []Connected) map[string]bool {
		w := &RouteWorld{Links: map[string]bool{"vpn0": true}, Connected: conn, Local: map[netip.Addr]bool{}, Nexthops: map[uint32]bool{}}
		a := &RoutesActual{Routes: map[string]KernelRoute{}, World: w, Owned: map[string]bool{v4.Key: true, v6.Key: true, terminal.Key: true}}
		out := map[string]bool{}
		for _, dr := range verifyRoutes(d, a) {
			if dr.Got == "removed-externally" {
				out[dr.Object] = dr.MustHold
			}
		}
		return out
	}
	none := must([]Connected{{Prefix: netip.MustParsePrefix("2001:db8:5::2/128"), Iface: "vpn0"}})
	if none[v4.Key] || !none[v6.Key] || !none[terminal.Key] {
		t.Errorf("no IPv4 address on vpn0: %v", none)
	}
	kept := must([]Connected{{Prefix: netip.MustParsePrefix("10.10.0.2/32"), Iface: "vpn0"}})
	if !kept[v4.Key] {
		t.Errorf("an IPv4 address on vpn0, and the route gone: %v", kept)
	}
}
