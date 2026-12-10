//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// The filter row fields that act on OSPF external routes (the routing read-back debt, part B2, A-2470), on an OSPFv2 and an
// OSPFv3 instance with FRR as the neighbour. The match fields are read from the kernel's table: the neighbour announces an
// external route with a metric and a tag, and a row of the instance's in-filter chain that rejects the route's own metric
// or tag takes it out, while the same row with another value (the control) leaves it. The set fields are read from the
// neighbour: the route the box redistributes through an out-filter row arrives with the tag or the metric the row gives.

func init() {
	coveredBy(map[string]string{
		"/routing/filter match-ospf-metric": "TestEveryFilterOSPF: an in-filter row that rejects the external metric 99 takes the neighbour's external route (metric 99, type 2) out of the kernel's table, OSPFv2 and OSPFv3, and the same row at 100 leaves it",
		"/routing/filter match-ospf-tag":    "TestEveryFilterOSPF: an in-filter row that rejects the tag 44 takes the neighbour's external route (tag 44) out of the kernel's table, OSPFv2 and OSPFv3, and the same row at 45 leaves it",
		"/routing/filter set-ospf-tag":      "TestEveryFilterOSPF: the route the box redistributes through an out-filter row with set-ospf-tag 77 reaches the neighbour with tag 77 and with tag 0 without the row, OSPFv2 and OSPFv3",
		"/routing/filter set-ospf-metric2":  "TestEveryFilterOSPF: the redistributed route reaches the neighbour with the external metric the row gives (321) and with the instance's 10000 without it, OSPFv2 and OSPFv3",
		"/routing/filter set-ospf-metric1":  "TestEveryFilterOSPF: with the instance's metric type 1, the redistributed route reaches the neighbour with the metric the row gives (400) plus the cost of the path (10), against the instance's 10000 plus 10 without the row, OSPFv2 and OSPFv3",
	})
}

const ospfX4, ospfX6 = "198.18.77.0/24", "2001:db8:77::/64"

func kernelOSPFX(e *ospfEnv, v string) string {
	flag, prefix := "-4", ospfX4
	if v == "3" {
		flag, prefix = "-6", ospfX6
	}
	if strings.Contains(e.b.NS.IP(flag, "route", "show", "proto", "bird", prefix), prefix) {
		return "present"
	}
	return "absent"
}

func TestEveryFilterOSPF(t *testing.T) {
	e := newOSPFLab(t)
	// The neighbour announces an external route per family, with metric 99, type 2 and tag 44.
	// They are connected networks of the neighbour's loopback, redistributed.
	e.fr.ns.IP("addr", "add", "198.18.77.1/24", "dev", "lo")
	e.fr.ns.IP("-6", "addr", "add", "2001:db8:77::1/64", "dev", "lo", "nodad")
	cfgOut := e.fr.vtyshAll("configure terminal",
		"route-map T44 permit 10", "set tag 44", "exit",
		"router ospf", "redistribute connected metric 99 metric-type 2 route-map T44", "exit",
		"router ospf6", "redistribute connected metric 99 metric-type 2 route-map T44")
	if !poll(90*time.Second, func() bool { return kernelOSPFX(e, "2") == "present" && kernelOSPFX(e, "3") == "present" }) {
		t.Fatalf("the neighbour external routes did not arrive: v2 %s v3 %s config: %s v2 db: %s v3 db: %s static: %s", kernelOSPFX(e, "2"), kernelOSPFX(e, "3"), cfgOut, e.fr.vtysh("show ip ospf database external"), e.fr.vtysh("show ipv6 ospf6 database as-external"), e.fr.vtysh("show ip route static"))
	}
	const ins = "/routing/ospf/instance"
	setBoth := func(o obj) {
		x := e.b.Begin()
		for _, v := range []string{"2", "3"} {
			x.Set(ins, e.inst[v], o)
		}
		x.Commit()
	}
	// ---- the match fields, on the in-filter chain "oin": accept unless the row rejects ----
	x := e.b.Begin()
	row := x.Add("/routing/filter", obj{"chain": "oin", "default-action": "accept", "action": "reject", "match-ospf-tag": 45})
	x.Commit()
	setBoth(obj{"in-filter": "oin"})
	read := func(want string) func() bool {
		return func() bool { return kernelOSPFX(e, "2") == want && kernelOSPFX(e, "3") == want }
	}
	for _, c := range []struct {
		field         string
		miss, hit     any
		missVal, desc string
	}{{"match-ospf-tag", 45, 44, "", "tag"}, {"match-ospf-metric", "100", "99", "", "metric"}} {
		x := e.b.Begin()
		x.Set("/routing/filter", row, obj{"match-ospf-tag": nil, "match-ospf-metric": nil})
		x.Commit()
		x = e.b.Begin()
		x.Set("/routing/filter", row, obj{c.field: c.miss})
		x.Commit()
		time.Sleep(5 * time.Second)
		if !poll(60*time.Second, read("present")) {
			t.Errorf("%s: with the row at %v (the control) the route is %s on v2 and %s on v3, not present", c.field, c.miss, kernelOSPFX(e, "2"), kernelOSPFX(e, "3"))
		}
		x = e.b.Begin()
		x.Set("/routing/filter", row, obj{c.field: c.hit})
		x.Commit()
		if !poll(60*time.Second, read("absent")) {
			t.Errorf("%s=%v: the route is %s on v2 and %s on v3, not absent", c.field, c.hit, kernelOSPFX(e, "2"), kernelOSPFX(e, "3"))
		}
	}
	setBoth(obj{"in-filter": nil})
	// ---- the set fields, on the out-filter chain "oout" of an instance that redistributes its connected routes ----
	l4, l6 := "198.18.9.1/32", "2001:db8:99::1/128"
	x = e.b.Begin()
	orow := x.Add("/routing/filter", obj{"chain": "oout", "default-action": "accept", "action": "accept"})
	x.Commit()
	setBoth(obj{"redistribute": []string{"connected"}, "out-filter": "oout"})
	frr := func(key string) func(string) string {
		return func(v string) string { return frrOSPFRoute(l4, l6, key)(e, v) }
	}
	wait := func(key, want string) bool {
		return poll(90*time.Second, func() bool { return frr(key)("2") == want && frr(key)("3") == want })
	}
	for _, c := range []struct {
		field, key string
		value      any
		base       obj
		def, want  string
	}{
		{"set-ospf-tag", "tag", 77, nil, "", "77"},
		{"set-ospf-metric2", "metric", 321, nil, "10000", "321"},
		{"set-ospf-metric1", "metric", 400, obj{"redistribute-metric-type": "1"}, "10010", "410"},
	} {
		if len(c.base) > 0 {
			setBoth(c.base)
		}
		if !wait(c.key, c.def) {
			t.Errorf("%s: without the row the neighbour's %s is %q (v2) and %q (v3), want %q (the control)", c.field, c.key, frr(c.key)("2"), frr(c.key)("3"), c.def)
		}
		x := e.b.Begin()
		x.Set("/routing/filter", orow, obj{c.field: c.value})
		x.Commit()
		if !wait(c.key, c.want) {
			t.Errorf("%s=%v: the neighbour's %s is %q (v2) and %q (v3), not %q", c.field, c.value, c.key, frr(c.key)("2"), frr(c.key)("3"), c.want)
		}
		x = e.b.Begin()
		x.Set("/routing/filter", orow, obj{c.field: nil})
		x.Commit()
		if len(c.base) > 0 {
			back := obj{}
			for k := range c.base {
				back[k] = nil
			}
			setBoth(back)
		}
	}
}
