package routing_test

import (
	"fmt"
	"testing"
)

// id is the id problems gives the row at index i.
func id(i int) string { return fmt.Sprintf("01J00000000000000000000%03d", i) }

const nhPath = "/routing/nexthop"

// Each nexthop rule fires, beside a near miss that doesn't (A-203).
func TestNexthopRules(t *testing.T) {
	v4 := func(name string) cfgRow {
		return r(nhPath, map[string]any{"name": name, "gateway": "192.0.2.1", "interface": "eth1"})
	}
	v6 := func(name string) cfgRow {
		return r(nhPath, map[string]any{"name": name, "gateway": "2001:db8::1", "interface": "eth1"})
	}
	cases := []struct {
		name       string
		code, rule string
		fires      []cfgRow
		misses     []cfgRow
	}{
		{"a group with a gateway", "E-NH-KIND", "group-and-single",
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}, "gateway": "192.0.2.2"})},
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}})}},
		{"nothing to send by", "E-NH-KIND", "nothing",
			[]cfgRow{r(nhPath, map[string]any{"name": "n"})},
			[]cfgRow{r(nhPath, map[string]any{"name": "n", "blackhole": true})}},
		{"a blackhole with a gateway", "E-NH-KIND", "with-gateway",
			[]cfgRow{r(nhPath, map[string]any{"name": "n", "blackhole": true, "gateway": "192.0.2.1"})},
			[]cfgRow{r(nhPath, map[string]any{"name": "n", "blackhole": true})}},
		{"a group in a group", "E-NH-MEMBER", "nested",
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}}), r(nhPath, map[string]any{"name": "h", "group": []any{id(1)}})},
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}}), r(nhPath, map[string]any{"name": "h", "group": []any{id(0)}})}},
		{"a member twice", "E-NH-MEMBER", "twice",
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(0)}})},
			[]cfgRow{v4("a"), v6("b"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}})}},
		{"a blackhole beside another", "E-NH-MEMBER", "blackhole",
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "b", "blackhole": true}), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}})},
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "b", "blackhole": true}), r(nhPath, map[string]any{"name": "g", "group": []any{id(1)}})}},
		{"weights not one per member", "E-NH-WEIGHT", "length",
			[]cfgRow{v4("a"), v6("b"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}, "weight": []any{3}})},
			[]cfgRow{v4("a"), v6("b"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}, "weight": []any{3, 1}})}},
		{"buckets on an mpath group", "E-NH-GROUP", "resilient-only",
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}, "buckets": 32})},
			[]cfgRow{v4("a"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}, "buckets": 32, "group-type": "resilient"})}},
		{"a weight on a single one", "E-NH-GROUP", "group-only",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "weight": []any{2}})},
			[]cfgRow{v4("a")}},
		{"a family that isn't the gateway's", "E-NH-FAMILY", "gateway",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "family": "ipv6"})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "family": "ipv4"})}},
		{"onlink with no interface", "E-NH-ONLINK", "needs-both",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "onlink": true})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "interface": "eth1", "onlink": true})}},
		{"an fdb one with an interface", "E-NH-FDB", "gateway-only",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "interface": "eth1", "fdb": true})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "fdb": true})}},
		{"an fdb one in a group that isn't", "E-NH-FDB", "fdb-member",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "fdb": true}), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "fdb": true}), r(nhPath, map[string]any{"name": "g", "group": []any{id(0)}, "fdb": true})}},
		{"a link-local gateway with no interface", "E-NH-GW", "link-local-needs-interface",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "fe80::1"})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "fe80::1", "interface": "eth1"})}},
		// Routes that name one.
		{"an IPv6 route through an IPv4 nexthop", "E-ROUTE-NH", "ipv4-nexthop",
			[]cfgRow{v4("a"), r("/ipv6/route", map[string]any{"dst-address": "2001:db8:9::/64", "nexthop-group": id(0)})},
			[]cfgRow{v6("a"), r("/ipv6/route", map[string]any{"dst-address": "2001:db8:9::/64", "nexthop-group": id(0)})}},
		{"an IPv6 route through a mixed group", "E-ROUTE-NH", "ipv4-nexthop",
			[]cfgRow{v4("a"), v6("b"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}}), r("/ipv6/route", map[string]any{"dst-address": "2001:db8:9::/64", "nexthop-group": id(2)})},
			[]cfgRow{v4("a"), v6("b"), r(nhPath, map[string]any{"name": "g", "group": []any{id(0), id(1)}}), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(2)})}},
		{"an IPv6 route through an interface nexthop of IPv4", "E-ROUTE-NH", "ipv4-nexthop",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "interface": "eth1"}), r("/ipv6/route", map[string]any{"dst-address": "2001:db8:9::/64", "nexthop-group": id(0)})},
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "interface": "eth1", "family": "ipv6"}), r("/ipv6/route", map[string]any{"dst-address": "2001:db8:9::/64", "nexthop-group": id(0)})}},
		{"a gateway beside a nexthop", "E-ROUTE-NH", "with-nexthop",
			[]cfgRow{v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0), "gateway": []any{"192.0.2.1"}})},
			[]cfgRow{v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)})}},
		{"a blackhole route with a nexthop", "E-ROUTE-NH", "with-nexthop",
			[]cfgRow{v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0), "type": "blackhole"})},
			[]cfgRow{v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)})}},
		{"a route through an fdb nexthop", "E-ROUTE-NH", "fdb",
			[]cfgRow{r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "fdb": true}), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)})},
			[]cfgRow{v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)})}},
	}
	for _, c := range cases {
		if ps := problems(t, c.fires...); !has(ps, c.code, c.rule) {
			t.Errorf("%s: no %s %s in %v", c.name, c.code, c.rule, ps)
		}
		if ps := problems(t, c.misses...); has(ps, c.code, c.rule) {
			t.Errorf("%s, near miss: %s %s fired: %v", c.name, c.code, c.rule, ps)
		}
	}
	// A route through a nexthop needs no gateway of its own, and one with neither still does.
	if ps := problems(t, v4("a"), r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)})); has(ps, "E-ROUTE-GW", "required") {
		t.Errorf("a route through a nexthop was asked for a gateway: %v", ps)
	}
	if ps := problems(t, r("/ip/route", map[string]any{"dst-address": "203.0.113.0/24"})); !has(ps, "E-ROUTE-GW", "required") {
		t.Errorf("a route with neither: %v", ps)
	}
}

// The kernel takes a nexthop's gateway on an interface only when an address there has it
// in its network, or onlink or link-local. The validator says so, as it does for a route, IPv4 and IPv6.
func TestNexthopGatewayResolves(t *testing.T) {
	nh := func(gw, dev string, more map[string]any) cfgRow {
		f := map[string]any{"name": "a", "gateway": gw, "interface": dev}
		for k, v := range more {
			f[k] = v
		}
		return r(nhPath, f)
	}
	for _, c := range []struct {
		name         string
		fires, quiet []cfgRow
	}{
		{"IPv4, no address on the port",
			[]cfgRow{nh("192.0.2.1", "eth1", nil)},
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.2/24", "interface": "eth1"}), nh("192.0.2.1", "eth1", nil)}},
		{"IPv6, no address on the port",
			[]cfgRow{nh("2001:db8::1", "eth1", nil)},
			[]cfgRow{r(addr6, map[string]any{"address": "2001:db8::2/64", "interface": "eth1"}), nh("2001:db8::1", "eth1", nil)}},
		{"an address on another port",
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.2/24", "interface": "eth2"}), nh("192.0.2.1", "eth1", nil)},
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.2/24", "interface": "eth1"}), nh("192.0.2.1", "eth1", nil)}},
		{"an address of another network",
			[]cfgRow{r(addr, map[string]any{"address": "198.51.100.2/24", "interface": "eth1"}), nh("192.0.2.1", "eth1", nil)},
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.2/24", "interface": "eth1"}), nh("192.0.2.1", "eth1", nil)}},
		{"onlink",
			[]cfgRow{nh("192.0.2.1", "eth1", nil)},
			[]cfgRow{nh("192.0.2.1", "eth1", map[string]any{"onlink": true})}},
		{"an IPv6 link-local gateway",
			[]cfgRow{nh("2001:db8::1", "eth1", nil)},
			[]cfgRow{nh("fe80::1", "eth1", nil)}},
	} {
		if ps := problems(t, c.fires...); !has(ps, "W-NH-RESOLVE", "unresolved") {
			t.Errorf("%s: no W-NH-RESOLVE in %v", c.name, ps)
		}
		if ps := problems(t, c.quiet...); has(ps, "W-NH-RESOLVE", "") {
			t.Errorf("%s, near miss: %v", c.name, ps)
		}
	}
}

// A nexthop's hand-set number is checked as a table's is: another row's is an error, and
// one in the range numbers are handed out from is warned.
func TestNexthopID(t *testing.T) {
	a := r(nhPath, map[string]any{"name": "a", "gateway": "192.0.2.1", "interface": "eth1", "nexthop-id": 5})
	for _, c := range []struct {
		name         string
		code, rule   string
		fires, quiet []cfgRow
	}{
		{"one number twice", "E-NH-ID", "duplicate",
			[]cfgRow{a, r(nhPath, map[string]any{"name": "b", "gateway": "2001:db8::1", "interface": "eth1", "nexthop-id": 5})},
			[]cfgRow{a, r(nhPath, map[string]any{"name": "b", "gateway": "2001:db8::1", "interface": "eth1", "nexthop-id": 6})}},
		{"a number in the pool's range", "W-NH-ID", "auto-range",
			[]cfgRow{r(nhPath, map[string]any{"name": "b", "gateway": "2001:db8::1", "interface": "eth1", "nexthop-id": 1000})},
			[]cfgRow{r(nhPath, map[string]any{"name": "b", "gateway": "2001:db8::1", "interface": "eth1", "nexthop-id": 999})}},
	} {
		if ps := problems(t, c.fires...); !has(ps, c.code, c.rule) {
			t.Errorf("%s: no %s in %v", c.name, c.code, ps)
		}
		if ps := problems(t, c.quiet...); has(ps, c.code, "") {
			t.Errorf("%s, near miss: %v", c.name, ps)
		}
	}
}
