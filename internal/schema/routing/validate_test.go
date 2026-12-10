package routing_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Every validation and lint rule has a case that fires it, and a near miss that doesn't. Rows are
// made through each field's real type, so a value here has passed its own check.

type cfgRow struct {
	path   string
	fields map[string]any
}

// r is a row of path with the fields. The path route stands for whichever static route table the row's
// destination belongs in: /ip/route for IPv4, /ipv6/route for IPv6.
func r(path string, fields map[string]any) cfgRow {
	if path == route {
		path = ipfam.RoutePathFor(fmt.Sprint(fields["dst-address"]))
	}
	return cfgRow{path, fields}
}

func problems(t *testing.T, rows ...cfgRow) []schema.Problem {
	t.Helper()
	return problemsWith(t, nil, rows...)
}

// problemsWith is problems with rows an addon publishes in the managed layer, which no config row holds.
func problemsWith(t *testing.T, managed []cfgRow, rows ...cfgRow) []schema.Problem {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		id := fmt.Sprintf("01J00000000000000000000%03d", i)
		row := schema.NewRow(id, "")
		if o.Kind == schema.Ordered {
			row = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range c.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.path, name)
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", c.path, name, err)
			}
			row = row.With(name, val)
		}
		b.Put(c.path, row)
	}
	cfg := b.Done()
	var layer *schema.Layer
	if managed != nil {
		layer = &schema.Layer{Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
		for i, c := range managed {
			o := reg.Object(c.path)
			id := fmt.Sprintf("01J00000000000000000009%03d", i)
			row := schema.NewRow(id, "")
			for name, v := range c.fields {
				val, err := o.Field(name).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", c.path, name, err)
				}
				row = row.With(name, val)
			}
			k := schema.RowKey{Path: c.path, ID: id}
			layer.Rows[k] = row
			layer.RowOwners[k] = "addon:vpn"
		}
	}
	out := schema.ValidateRows(reg, cfg)
	return append(out, schema.ValidateConfigLayer(reg, cfg, cfg, "", nil, layer)...)
}

func has(list []schema.Problem, code, rule string) bool {
	for _, p := range list {
		if p.Code == code && (rule == "" || p.Rule == rule) {
			return true
		}
	}
	return false
}

const (
	route = "route" // not a path: see r
	rule  = "/routing/rule"
	table = "/routing/table"
	check = "/routing/check"
	addr  = "/ip/address"
	addr6 = "/ipv6/address"
)

var tableRow = r(table, map[string]any{"name": "t1"})

// The family's own fields are only on its table (A-5217): the retired E-ROUTE-V4 and E-ROUTE-V6 are now the
// schema's own refusal. Each table has the fields of its family and not the other's (the controls), and a
// destination of the other family does not pass the table's type.
func TestRouteFamilyFields(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	r4, r6 := reg.Object(ipfam.Route4), reg.Object(ipfam.Route6)
	for _, c := range []struct {
		field string
		on4   bool
		on6   bool
	}{
		{"tos", true, false}, {"realm", true, false}, {"kernel-scope", true, false},
		{"src-address", false, true}, {"route-pref", false, true}, {"expires", false, true},
		{"gateway", true, true}, {"dst-address", true, true}, {"mtu", true, true},
	} {
		if got := r4.Field(c.field) != nil; got != c.on4 {
			t.Errorf("/ip/route has %s: %v, want %v", c.field, got, c.on4)
		}
		if got := r6.Field(c.field) != nil; got != c.on6 {
			t.Errorf("/ipv6/route has %s: %v, want %v", c.field, got, c.on6)
		}
	}
	for _, c := range []struct {
		o   *schema.Object
		dst string
		ok  bool
	}{
		{r4, "192.0.2.0/24", true}, {r4, "2001:db8:1::/48", false},
		{r6, "2001:db8:1::/48", true}, {r6, "192.0.2.0/24", false},
	} {
		_, err := c.o.Field("dst-address").Type.Normalize(c.dst)
		if (err == nil) != c.ok {
			t.Errorf("%s dst-address %s: error %v, want ok=%v", c.o.Path, c.dst, err, c.ok)
		}
	}
}

func TestRouteRules(t *testing.T) {
	cases := []struct {
		name string
		code string
		rows []cfgRow
		near []cfgRow
	}{
		{"a source route beside a plain one", "W-ROUTE-SHADOW",
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "type": "blackhole", "src-address": "2001:db8:2::/48"}), r(route, map[string]any{"dst-address": "2001:db8:1::/48", "type": "blackhole"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "type": "blackhole", "src-address": "2001:db8:2::/48"}), r(route, map[string]any{"dst-address": "2001:db8:3::/48", "type": "blackhole"})}},
		{"a TOS with ECN bits", "E-ROUTE-TOS",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole", "tos": 17})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole", "tos": 20})}},
		{"a type with a gateway", "E-ROUTE-GW",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole", "gateway": []any{"198.51.100.1"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole"})}},
		{"unicast with none", "E-ROUTE-GW",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}})}},
		{"mixed families", "E-ROUTE-GW",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"2001:db8::1"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"2001:db8::1"}})}},
		{"IPv4's link-local range needs no interface", "E-ROUTE-GW",
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"fe80::1"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"169.254.1.1"}})}},
		{"a link-local with no interface", "E-ROUTE-GW",
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"fe80::1"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"fe80::1%wan"}})}},
		{"pref-src of the other family", "E-ROUTE-SRC",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "pref-src": "2001:db8::1"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "pref-src": "192.0.2.1"})}},
		{"a check-gateway on an interface", "E-ROUTE-CHECK",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "check-gateway": "icmp"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1"}, "check-gateway": "icmp"})}},
		{"onlink with no interface", "E-ROUTE-ONLINK",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1"}, "onlink": true})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1%wan"}, "onlink": true})}},
		{"weight with the wrong length", "E-ROUTE-WEIGHT",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "weight": []any{1, 2}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "weight": []any{1}})}},
		{"IPv6 multipath with an interface", "E-ROUTE-MULTIPATH",
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"2001:db8::1", "wan"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1", "wan"}})}},
		{"IPv6 rows that would be multipath with an interface", "E-ROUTE-MULTIPATH",
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"2001:db8::1"}}), r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"wan"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"2001:db8::1"}}), r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"wan"}, "distance": 2})}},
		{"two rows of one key that disagree", "E-ROUTE-MERGE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "mtu": 1400}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}})}},
		// Rows of one key are one kernel route, so every setting it takes once has to agree.
		{"a standby's default beside the active's (IPv4)", "E-ROUTE-MERGE",
			[]cfgRow{r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.1%wan"}}), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%lan"}, "ha-role": "standby"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.1%wan"}}), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.1%lan"}, "ha-role": "standby", "distance": 2})}},
		{"a standby's default beside the active's (IPv6)", "E-ROUTE-MERGE",
			[]cfgRow{r(route, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8::1%wan"}}), r(route, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:1::1%lan"}, "ha-role": "standby"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8::1%wan"}}), r(route, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:1::1%lan"}, "ha-role": "any"})}},
		{"rows of one key that differ in a TCP metric", "E-ROUTE-MERGE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "initcwnd": 20}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "initcwnd": 20}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}, "initcwnd": 20})}},
		{"rows of one key that differ in their scope", "E-ROUTE-MERGE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "scope": 40}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "scope": 30}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"b"}})}},
		{"a gateway row beside a nexthop row", "E-ROUTE-MERGE",
			[]cfgRow{r(nhPath, map[string]any{"name": "n", "gateway": "192.0.2.1", "interface": "eth1"}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"198.51.100.1%wan"}})},
			[]cfgRow{r(nhPath, map[string]any{"name": "n", "gateway": "192.0.2.1", "interface": "eth1"}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": id(0)}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"198.51.100.1%wan"}, "distance": 2})}},
		{"one gateway twice", "E-ROUTE-DUP",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"a"}, "distance": 2})}},
		{"two blackholes of one key", "E-ROUTE-DUP",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "type": "blackhole", "distance": 2})}},
		{"a pref-src nothing puts on the box", "W-ROUTE-SRC",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "pref-src": "198.51.100.1"})},
			[]cfgRow{r(addr, map[string]any{"address": "198.51.100.1/32", "interface": "lo"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "pref-src": "198.51.100.1"})}},
		{"a gateway nothing reaches", "W-ROUTE-RESOLVE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1"}})},
			[]cfgRow{r(addr, map[string]any{"address": "198.51.100.2/24", "interface": "wan"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.1"}})}},
		{"advmss", "W-ROUTE-ADVMSS",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "advmss": 1300})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}})}},
		// On by default, so only a route that sets it by hand with nothing to withdraw it is told.
		{"flush-on-withdraw with no check", "W-ROUTE-FLUSH",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "flush-on-withdraw": true})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}})}},
		{"a blackhole over a connected network", "W-ROUTE-CONNECTED",
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.1/24", "interface": "wan"}), r(route, map[string]any{"dst-address": "192.0.2.0/25", "type": "blackhole"})},
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.1/24", "interface": "wan"}), r(route, map[string]any{"dst-address": "198.51.100.0/25", "type": "blackhole"})}},
		{"an interface no row defines", "W-ROUTE-IFACE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"ppp0"}})},
			[]cfgRow{r("/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "eth2", "user": "u"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"ppp0"}})}},
		{"an L2TP session's interface is defined too", "W-ROUTE-IFACE",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"l2tp0"}})},
			[]cfgRow{r("/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.130", "user": "u"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"l2tp0"}})}},
		{"a loopback's route", "W-ROUTE-LOOPBACK",
			[]cfgRow{r("/interface/loopback", map[string]any{"name": "lo0"}), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"lo0"}})},
			[]cfgRow{r("/interface/loopback", map[string]any{"name": "lo0"}), r(route, map[string]any{"dst-address": "192.0.2.1/32", "gateway": []any{"lo0"}})}},
		{"arp-ignore on an address-less interface", "W-ROUTE-ARP",
			[]cfgRow{r("/ip/settings/interface", map[string]any{"interface": "v1", "arp-ignore": "1"}), r(route, map[string]any{"dst-address": "192.0.2.5/32", "gateway": []any{"v1"}, "pref-src": "198.51.100.1"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.5/32", "gateway": []any{"v1"}, "pref-src": "198.51.100.1"})}},
		{"arp-ignore's near miss is an interface with an address", "W-ROUTE-ARP",
			[]cfgRow{r("/ip/settings/interface", map[string]any{"interface": "v1", "arp-ignore": "1"}), r(route, map[string]any{"dst-address": "192.0.2.5/32", "gateway": []any{"v1"}, "pref-src": "198.51.100.1"})},
			[]cfgRow{r("/ip/settings/interface", map[string]any{"interface": "v1", "arp-ignore": "1"}), r(addr, map[string]any{"address": "192.0.2.1/32", "interface": "v1"}), r(route, map[string]any{"dst-address": "192.0.2.5/32", "gateway": []any{"v1"}, "pref-src": "198.51.100.1"})}},
	}
	for _, c := range cases {
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s", c.name, c.code)
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s: %v", c.name, c.code, problems(t, c.near...))
		}
	}
}

func TestRuleRules(t *testing.T) {
	cases := []struct {
		name string
		code string
		rows []cfgRow
		near []cfgRow
	}{
		{"no table", "E-RULE-TABLE", []cfgRow{r(rule, map[string]any{})}, []cfgRow{r(rule, map[string]any{"table": "main"})}},
		{"a goto back", "E-RULE-GOTO",
			[]cfgRow{r(rule, map[string]any{"table": "main"}), r(rule, map[string]any{"goto": "01J00000000000000000000000"})},
			[]cfgRow{r(rule, map[string]any{"goto": "01J00000000000000000000001"}), r(rule, map[string]any{"table": "main"})}},
		{"a goto with a table", "E-RULE-GOTO",
			[]cfgRow{r(rule, map[string]any{"goto": "01J00000000000000000000001", "table": "main"}), r(rule, map[string]any{"table": "main"})},
			[]cfgRow{r(rule, map[string]any{"goto": "01J00000000000000000000001"}), r(rule, map[string]any{"table": "main"})}},
		{"dscp and tos", "E-RULE-DSCP", []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "46", "tos": 16})}, []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "46"})}},
		{"a flow label on IPv4", "E-RULE-FLOWLABEL", []cfgRow{r(rule, map[string]any{"table": "main", "flow-label": "0x12345"})}, []cfgRow{r(rule, map[string]any{"table": "main", "flow-label": "0x12345", "family": "ipv6"})}},
		{"a blackhole with a table", "E-RULE-TABLE", []cfgRow{r(rule, map[string]any{"action": "blackhole", "table": "main"})}, []cfgRow{r(rule, map[string]any{"action": "blackhole"})}},
		{"lookup-only on main", "E-RULE-TABLE", []cfgRow{r(rule, map[string]any{"action": "lookup-only-in-table", "table": "main"})}, []cfgRow{r(rule, map[string]any{"table": "main"})}},
		{"a suppression with lookup-only", "E-RULE-SUPPRESS", []cfgRow{tableRow, r(rule, map[string]any{"action": "lookup-only-in-table", "table": "01J00000000000000000000000", "suppress-prefixlength": 0})}, []cfgRow{tableRow, r(rule, map[string]any{"table": "01J00000000000000000000000", "suppress-prefixlength": 0})}},
		{"a suppression longer than IPv4 has", "E-RULE-SUPPRESS", []cfgRow{r(rule, map[string]any{"table": "main", "suppress-prefixlength": 40, "family": "ipv4"})}, []cfgRow{r(rule, map[string]any{"table": "main", "suppress-prefixlength": 40, "family": "ipv6"})}},
		{"both families with an address", "E-RULE-FAMILY", []cfgRow{r(rule, map[string]any{"table": "main", "family": "both", "src-address": "192.0.2.0/24"})}, []cfgRow{r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24"})}},
		{"both kinds of mark", "E-RULE-MARK", []cfgRow{r(rule, map[string]any{"table": "main", "fwmark": 1, "routing-mark": "m"})}, []cfgRow{r(rule, map[string]any{"table": "main", "fwmark": 1})}},
		{"a mask with no mark", "E-RULE-MARK", []cfgRow{r(rule, map[string]any{"table": "main", "fwmask": 1})}, []cfgRow{r(rule, map[string]any{"table": "main", "fwmark": 1, "fwmask": 1})}},
		{"a mark in the routing field", "E-RULE-MARK", []cfgRow{r(rule, map[string]any{"table": "main", "fwmark": 0x1000})}, []cfgRow{r(rule, map[string]any{"table": "main", "fwmark": 0x1000, "fwmask": 0xfff})}},
		{"ports with a protocol that has none", "E-RULE-PORT", []cfgRow{r(rule, map[string]any{"table": "main", "dst-port": "80", "ip-protocol": "icmp"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dst-port": "80", "ip-protocol": "tcp"})}},
		{"a range backwards", "E-RULE-PORT", []cfgRow{r(rule, map[string]any{"table": "main", "dst-port": "2000-1000"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dst-port": "1000-2000"})}},
		{"addresses of two families", "E-RULE-FAMILY", []cfgRow{r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24", "dst-address": "2001:db8::/32"})}, []cfgRow{r(rule, map[string]any{"table": "main", "src-address": "2001:db8:1::/48", "dst-address": "2001:db8::/32"})}},
		{"a family against an address", "E-RULE-FAMILY", []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "src-address": "192.0.2.0/24"})}, []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv4", "src-address": "192.0.2.0/24"})}},
		{"tos's ECN bits", "E-RULE-TOS", []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "tos": 0x21})}, []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "tos": 0x20})}},
		{"tos beyond IPv4's bits", "E-RULE-TOS", []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv4", "tos": 0x20})}, []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv4", "tos": 0x10})}},
		{"a uid range backwards", "E-RULE-UID", []cfgRow{r(rule, map[string]any{"table": "main", "uid-range": "9-1"})}, []cfgRow{r(rule, map[string]any{"table": "main", "uid-range": "1-9"})}},
		// The limits are the protocols': a DSCP is 6 bits, a flow label 20.
		{"dscp above 63", "E-RULE-DSCP", []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "99"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "63"})}},
		{"dscp mask above 63", "E-RULE-DSCP", []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "32/0x40"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "32/0x3f"})}},
		{"dscp mask in decimal above 63", "E-RULE-DSCP", []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "32/64"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "32/56"})}},
		{"dscp not a number to the backend", "E-RULE-DSCP", []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "08"})}, []cfgRow{r(rule, map[string]any{"table": "main", "dscp": "8"})}},
		{"flow-label above 20 bits", "E-RULE-FLOWLABEL", []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "flow-label": "1048576"})}, []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "flow-label": "1048575"})}},
		{"flow-label mask in decimal above 20 bits", "E-RULE-FLOWLABEL", []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "flow-label": "65536/2000000"})}, []cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "flow-label": "65536/983040"})}},
		{"before-vrf", "W-RULE-BEFORE", []cfgRow{r(rule, map[string]any{"table": "main", "before-vrf": true})}, []cfgRow{r(rule, map[string]any{"table": "main"})}},
		{"uid-range on arriving traffic", "W-RULE-LOCAL", []cfgRow{r(rule, map[string]any{"table": "main", "interface": "wan", "uid-range": "1-2"})}, []cfgRow{r(rule, map[string]any{"table": "main", "interface": "lo", "uid-range": "1-2"})}},
		{"a source rule with strict rp-filter", "W-RULE-RP",
			[]cfgRow{r("/ip/settings/interface", map[string]any{"interface": "wan", "rp-filter": "strict"}), r(rule, map[string]any{"table": "main", "interface": "wan", "src-address": "192.0.2.0/24"})},
			[]cfgRow{r("/ip/settings/interface", map[string]any{"interface": "wan", "rp-filter": "loose"}), r(rule, map[string]any{"table": "main", "interface": "wan", "src-address": "192.0.2.0/24"})}},
		{"a rule an earlier one hides", "W-RULE-UNREACHABLE",
			[]cfgRow{r(rule, map[string]any{"action": "blackhole"}), r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24"})},
			[]cfgRow{r(rule, map[string]any{"table": "main"}), r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24"})}},
		{"a wider match ends it", "W-RULE-UNREACHABLE",
			[]cfgRow{r(rule, map[string]any{"action": "blackhole", "src-address": "192.0.2.0/24"}), r(rule, map[string]any{"table": "main", "src-address": "192.0.2.128/25"})},
			[]cfgRow{r(rule, map[string]any{"action": "blackhole", "src-address": "192.0.2.128/25"}), r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24"})}},
	}
	for _, c := range cases {
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s", c.name, c.code)
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s", c.name, c.code)
		}
	}
}

func TestTableRules(t *testing.T) {
	cases := []struct {
		name, code string
		rows, near []cfgRow
	}{
		{"a built-in name", "E-TABLE-BUILTIN", []cfgRow{r(table, map[string]any{"name": "main"})}, []cfgRow{r(table, map[string]any{"name": "mains"})}},
		{"a managed name", "E-TABLE-MANAGED", []cfgRow{r(table, map[string]any{"name": "return-wan1-ipv4"})}, []cfgRow{r(table, map[string]any{"name": "returns"})}},
		{"a reserved number", "E-TABLE-ID", []cfgRow{r(table, map[string]any{"name": "a", "table-id": 254})}, []cfgRow{r(table, map[string]any{"name": "a", "table-id": 252})}},
		{"a number twice", "E-TABLE-ID", []cfgRow{r(table, map[string]any{"name": "a", "table-id": 50}), r(table, map[string]any{"name": "b", "table-id": 50})}, []cfgRow{r(table, map[string]any{"name": "a", "table-id": 50}), r(table, map[string]any{"name": "b", "table-id": 51})}},
		{"a number in the range numbers come from", "W-TABLE-ID", []cfgRow{r(table, map[string]any{"name": "a", "table-id": 1000})}, []cfgRow{r(table, map[string]any{"name": "a", "table-id": 999})}},
	}
	for _, c := range cases {
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s", c.name, c.code)
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s", c.name, c.code)
		}
	}
}

func TestCheckRules(t *testing.T) {
	cases := []struct {
		name, code string
		rows, near []cfgRow
	}{
		{"dns with no name", "E-CHECK-DNS", []cfgRow{r(check, map[string]any{"name": "c", "type": "dns", "target": "192.0.2.1"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "dns", "target": "192.0.2.1", "dns-name": "a.example.test"})}},
		{"an IPv6 answer to an A question", "E-CHECK-DNS", []cfgRow{r(check, map[string]any{"name": "c", "type": "dns", "target": "192.0.2.1", "dns-name": "a.example.test", "dns-expect": "2001:db8::5"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "dns", "target": "192.0.2.1", "dns-name": "a.example.test", "dns-type": "AAAA", "dns-expect": "2001:db8::5"})}},
		{"http path without a leading slash", "E-CHECK-HTTP", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "health"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "/health"})}},
		{"http path that makes the target userinfo", "E-CHECK-HTTP", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "@198.51.100.7/"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "/x@y"})}},
		{"http path with a space", "E-CHECK-HTTP", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "/a b"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "/a%20b"})}},
		{"http path without a slash on an IPv6 target", "E-CHECK-HTTP", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "2001:db8::1", "http-url-path": "status"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "2001:db8::1", "http-url-path": "/status"})}},
		{"tcp-send on icmp", "E-WHEN", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "tcp-send": "hi"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "tcp", "port": 22, "target": "192.0.2.1", "tcp-send": "hi"})}},
		{"a mark beside the path's own", "E-CHECK-MARK", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1", "fwmark": 5})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "fwmark": 5})}},
		// The fields other rules match on, the routing marks, the return path and the tools' probes.
		{"a mark in the routing-mark field", "E-CHECK-MARK", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "fwmark": 0x5000})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "fwmark": 0x500})}},
		{"a mark in the return-path field", "E-CHECK-MARK", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "fwmark": 0x01000000})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "fwmark": 0x00100000})}},
		{"a mark in the tools' probe field", "E-CHECK-MARK", []cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::1", "fwmark": 0x80000000})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::1", "fwmark": 0xfff})}},
		{"a round longer than the interval", "E-CHECK-ROUND", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "interval": "1s", "packet-count": 10, "packet-interval": "100ms"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "interval": "1s", "packet-count": 9, "packet-interval": "100ms"})}},
		{"a CA before certificates exist", "E-NOT-YET", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-tls-ca": "mine"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1"})}},
		{"tcp with no port", "E-CHECK-PORT", []cfgRow{r(check, map[string]any{"name": "c", "type": "tcp", "target": "192.0.2.1"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "tcp", "target": "192.0.2.1", "port": 22})}},
		{"icmp with a port", "E-WHEN", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "port": 22})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"})}},
		{"a setting for another type", "E-WHEN", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "http-url-path": "/x"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-url-path": "/x"})}},
		{"a source of another family", "E-CHECK-FAMILY", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-address": "2001:db8::1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-address": "198.51.100.1"})}},
		{"a gateway of another family", "E-CHECK-FAMILY", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "2001:db8::1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::2", "gateway": "2001:db8::1"})}},
		{"an interval under the timeout", "E-CHECK-TIME", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "interval": "1s", "timeout": "2s"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "interval": "2s", "timeout": "2s"})}},
		{"a link-local gateway with no interface", "E-CHECK-GW", []cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::2", "gateway": "fe80::1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::2", "gateway": "fe80::1", "source-interface": "wan"})}},
		{"a link-local target with no interface", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": "fe80::1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "fe80::1", "source-interface": "wan"})}},
		{"a host name on icmp", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": "probe.example.test"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"})}},
		{"statuses out of range", "E-CHECK-STATUS", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-expect-status": "200-999"})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-expect-status": "200-299,301"})}},
		// A-1749: gateway=dhcp needs the lease's interface, a DHCP client on it, and an IPv4 target.
		{"gateway=dhcp with no interface", "E-CHECK-DHCPGW", []cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp"})},
			[]cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp", "source-interface": "wan"})}},
		{"gateway=dhcp with no DHCP client there", "E-CHECK-DHCPGW", []cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan2"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp", "source-interface": "wan"})},
			[]cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp", "source-interface": "wan"})}},
		{"gateway=dhcp with a disabled DHCP client", "E-CHECK-DHCPGW", []cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan", "disabled": true}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp", "source-interface": "wan"})},
			[]cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "dhcp", "source-interface": "wan"})}},
		{"gateway=dhcp with an IPv6 target", "E-CHECK-DHCPGW", []cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "2001:db8::1", "gateway": "dhcp", "source-interface": "wan"})},
			[]cfgRow{r("/ip/dhcp-client", map[string]any{"interface": "wan"}), r(check, map[string]any{"name": "c", "target": "198.51.100.9", "gateway": "dhcp", "source-interface": "wan"})}},
		{"verify off", "W-CHECK-TLS", []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1", "http-tls-verify": false})}, []cfgRow{r(check, map[string]any{"name": "c", "type": "http", "target": "192.0.2.1"})}},
		{"a target that's the gateway", "W-CHECK-HOP", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "192.0.2.1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "198.51.100.1", "gateway": "192.0.2.1"})}},
		// Two of three are enough, as one outage of the target moves both their uplinks.
		{"two checks on one target", "W-CHECK-SHARED", []cfgRow{r(check, map[string]any{"name": "a", "target": "192.0.2.1"}), r(check, map[string]any{"name": "b", "target": "192.0.2.1"}), r(check, map[string]any{"name": "c", "target": "192.0.2.3"})},
			[]cfgRow{r(check, map[string]any{"name": "a", "target": "192.0.2.1"}), r(check, map[string]any{"name": "b", "target": "192.0.2.2"}), r(check, map[string]any{"name": "c", "target": "192.0.2.3"})}},
		{"every check on one target", "W-CHECK-SHARED", []cfgRow{r(check, map[string]any{"name": "a", "target": "192.0.2.1"}), r(check, map[string]any{"name": "b", "target": "192.0.2.1"})}, []cfgRow{r(check, map[string]any{"name": "a", "target": "192.0.2.1"}), r(check, map[string]any{"name": "b", "target": "192.0.2.2"})}},
		// A-5175: two uplinks over the same three targets with a quorum of two don't warn; the same with
		// down-when=1, which one target's failure moves, does.
		{"two checks of the same targets, each down on one", "W-CHECK-SHARED",
			[]cfgRow{r(check, map[string]any{"name": "a", "target": three4, "down-when": 1}), r(check, map[string]any{"name": "b", "target": three4, "down-when": 1})},
			[]cfgRow{r(check, map[string]any{"name": "a", "target": three4, "down-when": 2}), r(check, map[string]any{"name": "b", "target": three4})}},
		// A-5170: the quorum and the target list.
		{"down-when above the targets", "E-CHECK-QUORUM", []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "down-when": 4})}, []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "down-when": 3})}},
		{"up-when above the targets", "E-CHECK-QUORUM", []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "up-when": 2})}, []cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "up-when": 1})}},
		{"a quorum both ways at once", "E-CHECK-QUORUM", []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "down-when": 1, "up-when": 2})}, []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "down-when": 1, "up-when": "all"})}},
		{"majority down with up-when=1", "E-CHECK-QUORUM", []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "up-when": 1})}, []cfgRow{r(check, map[string]any{"name": "c", "target": three4, "up-when": "majority"})}},
		{"targets of two families", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"192.0.2.1", "2001:db8::1"}})}, []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"2001:db8::2", "2001:db8::1"}})}},
		{"current-router with another target", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"current-router", "2001:db8::1"}, "source-interface": "wan"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"2001:db8::3", "2001:db8::1"}, "source-interface": "wan"})}},
		{"a host name among addresses", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"192.0.2.1", "probe.example.test"}})}, []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"192.0.2.1", "192.0.2.2"}})}},
		{"a link-local second target with no interface", "E-CHECK-TARGET", []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"2001:db8::1", "fe80::1"}})}, []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"2001:db8::1", "fe80::1"}, "source-interface": "wan"})}},
		{"a second target that's the gateway", "W-CHECK-HOP", []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"198.51.100.1", "192.0.2.1"}, "gateway": "192.0.2.1"})}, []cfgRow{r(check, map[string]any{"name": "c", "target": []any{"198.51.100.1", "198.51.100.2"}, "gateway": "192.0.2.1"})}},
	}
	for _, c := range cases {
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s", c.name, c.code)
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s", c.name, c.code)
		}
	}
}

// A check's relation to its route: the rows refer to one another by id, which the helper gives in
// order, so the check is row 000 and a route is 001.
func TestCheckAgainstItsRoute(t *testing.T) {
	const checkID = "01J00000000000000000000000"
	route := func(dst string) cfgRow {
		return r(route, map[string]any{"dst-address": dst, "gateway": []any{"198.51.100.1"}, "check": checkID})
	}
	cases := []struct {
		name, code string
		rows, near []cfgRow
	}{
		{"a path through the route it controls", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"}), route("0.0.0.0/0")},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1"}), route("0.0.0.0/0")}},
		{"it doesn't cover the target", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"}), route("192.0.2.0/24")},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "203.0.113.1"}), route("192.0.2.0/24")}},
		{"bound, with a far target", "W-CHECK-BOUND",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan"}), route("0.0.0.0/0")},
			[]cfgRow{r(addr, map[string]any{"address": "192.0.2.2/24", "interface": "wan"}), r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan"}), route("0.0.0.0/0")}},
		// A DHCP client's default, which the config never holds as a route row, gets the same.
		{"a DHCP default's check through that default", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})}},
		{"a DHCP default's check bound, with a far target", "W-CHECK-BOUND",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan", "gateway": "198.51.100.1"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})}},
		// A-1749: gateway=dhcp is the near miss a DHCP client's own check is told to use: it escapes the
		// default it withdraws, and is neither E-CHECK-SELF nor W-CHECK-BOUND.
		{"a DHCP default's check following the lease's router", "W-CHECK-BOUND",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan", "gateway": "dhcp"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})}},
		{"a DHCP default's check following the lease's router isn't self", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "wan", "gateway": "dhcp"}), r("/ip/dhcp-client", map[string]any{"interface": "wan", "default-route-check": checkID})}},
		// A PPP session's IPv4 and IPv6 defaults. Bound to the session, a far target is fine,
		// as a point-to-point link has no neighbour to look for.
		{"a PPP default's check through that default", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::1"}), r("/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "eth1", "user": "u", "add-default-route6": true, "default-route6-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8::1", "source-interface": "ppp0"}), r("/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "eth1", "user": "u", "add-default-route6": true, "default-route6-check": checkID})}},
		{"a PPP default's check bound to the session isn't told to set a gateway", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1"}), r("/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.130", "user": "u", "add-default-route": true, "default-route-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "source-interface": "l2tp0"}), r("/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "198.51.100.130", "user": "u", "add-default-route": true, "default-route-check": checkID})}},
		// A-1750: the checked copy of an advertised default is held to the same rules: a check through
		// it is refused, and one with the router's link-local address as its gateway escapes it.
		{"an advertised default's check through that default", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "fe80::1", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		// A-3729: current-router escapes the default it controls, as a link-local gateway does, and needs
		// the interface and the settings row that names the check.
		{"an advertised default's check following the current router isn't self", "E-CHECK-SELF",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		{"current-router with no interface", "E-CHECK-RAGW",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		{"current-router with no ra-default-check naming the check", "E-CHECK-RAGW",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2"})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		{"current-router with an IPv4 target", "E-CHECK-RAGW",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		{"target current-router with a gateway of its own", "E-CHECK-RAGW",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "current-router", "gateway": "fe80::1", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "current-router", "source-interface": "wan"}), r("/ipv6/settings/interface", map[string]any{"interface": "wan", "accept-ra": "2", "ra-default-check": checkID})}},
		{"initial-state=up on a default", "W-CHECK-INITIAL",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1", "initial-state": "up"}), route("0.0.0.0/0")},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1", "initial-state": "up"}), route("203.0.113.0/24")}},
		{"disabled, driving a route", "W-CHECK-DISABLED",
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1", "disabled": true}), route("0.0.0.0/0")},
			[]cfgRow{r(check, map[string]any{"name": "c", "target": "192.0.2.1", "gateway": "198.51.100.1"}), route("0.0.0.0/0")}},
	}
	for _, c := range cases {
		if c.code == "W-CHECK-BOUND" && len(c.near) == 3 {
			// Rows move by one, so the near miss's check is row 001.
			c.near[2] = r(routeP(), map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.1"}, "check": "01J00000000000000000000001"})
		}
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s: %v", c.name, c.code, problems(t, c.rows...))
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s", c.name, c.code)
		}
		if strings.Contains(c.name, "bound to the session") && has(problems(t, c.near...), "W-CHECK-BOUND", "") {
			t.Errorf("%s: a check bound to a PPP session was told to set a gateway", c.name)
		}
	}
}

func routeP() string { return route }

// three4 is three IPv4 targets, a list as the API sends it.
var three4 = []any{"198.51.100.1", "198.51.100.2", "198.51.100.3"}

// A-5171: a single target, as a stored config or an API client has it, is a list of one, and reads
// back as the one value it was; a list of several is refused at more than 16 and with a repeat.
func TestCheckTargetIsAListOfOne(t *testing.T) {
	tt := routing.CheckTargetsType
	one, err := tt.Normalize("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if one.String() != `["192.0.2.1"]` || !slices.Equal(routing.CheckTargets(one), []string{"192.0.2.1"}) {
		t.Errorf("one value: %s, %v", one, routing.CheckTargets(one))
	}
	list, err := tt.Normalize([]any{"192.0.2.1"})
	if err != nil || list != one {
		t.Errorf("the same as a list of one: %s %v", list, err)
	}
	if _, err := tt.Normalize([]any{"192.0.2.1", "192.0.2.1"}); err == nil {
		t.Error("a repeated target is taken")
	}
	var many []any
	for i := 1; i <= routing.CheckMaxTargets+1; i++ {
		many = append(many, fmt.Sprintf("192.0.2.%d", i))
	}
	if _, err := tt.Normalize(many); err == nil {
		t.Error("17 targets are taken")
	}
	if _, err := tt.Normalize(many[:routing.CheckMaxTargets]); err != nil {
		t.Errorf("the near miss: 16 targets are refused: %v", err)
	}
	if _, err := tt.Normalize([]any{}); err == nil {
		t.Error("no target is taken")
	}
	// The control: a list type without OneAsList still refuses one value.
	plain := tt
	plain.OneAsList = false
	if _, err := plain.Normalize("192.0.2.1"); err == nil {
		t.Error("the control: a plain list took one value")
	}
	for _, c := range []struct {
		down, up string
		n        int
		d, u     int
	}{{"majority", "auto", 1, 1, 1}, {"majority", "auto", 3, 2, 2}, {"majority", "auto", 4, 3, 2}, {"all", "auto", 3, 3, 1}, {"1", "auto", 3, 1, 3}, {"2", "all", 3, 2, 3}, {"majority", "majority", 2, 2, 2}, {"", "", 3, 2, 2}} {
		if d, u := routing.CheckQuorum(c.down, c.up, c.n); d != c.d || u != c.u {
			t.Errorf("down-when=%s up-when=%s of %d: %d and %d, wanted %d and %d", c.down, c.up, c.n, d, u, c.d, c.u)
		}
	}
}

// N5: a route through a WireGuard interface whose peer is an addon's, published in the managed layer, is
// allowed by that peer, as the kernel has it. Each family, with the same route and no managed peer as the
// control that still warns, and a managed peer that does not allow the route as the near miss.
func TestNoPeerWarningSeesManagedPeers(t *testing.T) {
	const wgID = "01J00000000000000000000000"
	mpeer := func(allowed string) cfgRow {
		return r("/interface/wireguard/peer", map[string]any{"interface": wgID, "public-key": "uF2QxJk0Cq0ZS2bO9Zz9V3kYJ0mF2c7oXr3h5n2vWz0=", "allowed-address": []any{allowed}})
	}
	for _, c := range []struct{ dst, all, other string }{
		{"192.0.2.0/24", "0.0.0.0/0", "10.0.0.0/8"},
		{"2001:db8:1::/48", "::/0", "2001:db8:5::/48"},
	} {
		rows := []cfgRow{r("/interface/wireguard", map[string]any{"name": "vpn0"}), r(route, map[string]any{"dst-address": c.dst, "gateway": []any{"vpn0"}})}
		if !has(problemsWith(t, nil, rows...), "W-WG-NOPEER", "") {
			t.Errorf("%s: control, no peer anywhere, should warn", c.dst)
		}
		if has(problemsWith(t, []cfgRow{mpeer(c.all)}, rows...), "W-WG-NOPEER", "") {
			t.Errorf("%s: a managed peer that allows it should silence the warning", c.dst)
		}
		if !has(problemsWith(t, []cfgRow{mpeer(c.other)}, rows...), "W-WG-NOPEER", "") {
			t.Errorf("%s: a managed peer that does not allow it should still warn", c.dst)
		}
	}
}

// The lints over routes and tunnels. Peers name their tunnel by id, which is row 000.
func TestLint(t *testing.T) {
	const wgID = "01J00000000000000000000000"
	wg := func(more map[string]any) cfgRow {
		f := map[string]any{"name": "wg0"}
		for k, v := range more {
			f[k] = v
		}
		return r("/interface/wireguard", f)
	}
	peer := func(ep string) cfgRow {
		return r("/interface/wireguard/peer", map[string]any{"interface": wgID, "public-key": "uF2QxJk0Cq0ZS2bO9Zz9V3kYJ0mF2c7oXr3h5n2vWz0=", "endpoint-address": ep, "endpoint-port": 51820, "allowed-address": []any{"10.0.0.0/8"}})
	}
	cases := []struct {
		name, code string
		rows, near []cfgRow
	}{
		{"a route over the endpoint", "E-WG-LOOP",
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"wg0"}})},
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"wg0"}}), r(route, map[string]any{"dst-address": "203.0.113.5/32", "gateway": []any{"wan"}})}},
		{"its near miss is a route that doesn't cover it", "E-WG-LOOP",
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"wg0"}})},
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "10.1.0.0/16", "gateway": []any{"wg0"}})}},
		{"a mark and its rule keep it out", "E-WG-LOOP",
			[]cfgRow{wg(map[string]any{"fwmark": 0x51}), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"wg0"}})},
			[]cfgRow{wg(map[string]any{"fwmark": 0x51}), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"wg0"}}), r(rule, map[string]any{"fwmark": 0x51, "table": "main"})}},
		{"on IPv6 too", "E-WG-LOOP",
			[]cfgRow{wg(nil), peer("2001:db8::5"), r(route, map[string]any{"dst-address": "::/0", "gateway": []any{"wg0"}})},
			[]cfgRow{wg(nil), peer("2001:db8::5"), r(route, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []any{"wg0"}})}},
		{"a route no peer allows", "W-WG-NOPEER",
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wg0"}})},
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "10.1.0.0/16", "gateway": []any{"wg0"}})}},
		{"a mark with no rule", "W-WG-MARK",
			[]cfgRow{wg(map[string]any{"fwmark": 0x51})},
			[]cfgRow{wg(map[string]any{"fwmark": 0x51}), r(rule, map[string]any{"fwmark": 0x51, "table": "main"})}},
		{"a mask lets a rule see it", "W-WG-MARK",
			[]cfgRow{wg(map[string]any{"fwmark": 0x51}), r(rule, map[string]any{"fwmark": 0x52, "fwmask": 0xff, "table": "main"})},
			[]cfgRow{wg(map[string]any{"fwmark": 0x51}), r(rule, map[string]any{"fwmark": 0x50, "fwmask": 0xf0, "table": "main"})}},
		{"mtu plus overhead over the way there", "W-WG-PATHMTU",
			[]cfgRow{wg(map[string]any{"mtu": 1500}), peer("198.51.100.9"), r(addr, map[string]any{"address": "198.51.100.1/24", "interface": "wan"}), r("/interface/vlan", map[string]any{"name": "wan", "vlan-id": 5, "parent": "eth0"})},
			[]cfgRow{wg(map[string]any{"mtu": 1420}), peer("198.51.100.9"), r(addr, map[string]any{"address": "198.51.100.1/24", "interface": "wan"}), r("/interface/vlan", map[string]any{"name": "wan", "vlan-id": 5, "parent": "eth0"})}},
		{"against a route's own mtu", "W-WG-PATHMTU",
			[]cfgRow{wg(nil), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"wan"}, "mtu": 1400})},
			[]cfgRow{wg(map[string]any{"mtu": 1300}), peer("203.0.113.5"), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"wan"}, "mtu": 1400})}},
		{"a tunnel's own loop", "E-TUN-LOOP",
			[]cfgRow{r("/interface/gre", map[string]any{"name": "g0", "remote-address": "203.0.113.5"}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"g0"}})},
			[]cfgRow{r("/interface/gre", map[string]any{"name": "g0", "remote-address": "203.0.113.5"}), r(route, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"g0"}}), r(route, map[string]any{"dst-address": "203.0.113.5/32", "gateway": []any{"wan"}})}},
		{"too many interfaces to pin", "E-RET-MAX", manyDefaults(32), manyDefaults(31)},
	}
	for _, c := range cases {
		if !has(problems(t, c.rows...), c.code, "") {
			t.Errorf("%s: no %s: %v", c.name, c.code, problems(t, c.rows...))
		}
		if has(problems(t, c.near...), c.code, "") {
			t.Errorf("%s: the near miss got %s", c.name, c.code)
		}
	}
}

func manyDefaults(n int) []cfgRow {
	var out []cfgRow
	for i := 0; i < n; i++ {
		out = append(out, r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{fmt.Sprintf("192.0.2.1%%wan%d", i)}}))
	}
	return out
}

func TestRuleFamilies(t *testing.T) {
	for _, c := range []struct {
		fam, src, dst string
		want          string
	}{
		{"auto", "", "", "[4 6]"},
		{"auto", "192.0.2.0/24", "", "[4]"},
		{"auto", "", "2001:db8::/32", "[6]"},
		{"both", "", "", "[4 6]"},
		{"ipv4", "", "", "[4]"},
		{"ipv6", "", "", "[6]"},
	} {
		if got := fmt.Sprint(schemaFamilies(c.fam, c.src, c.dst)); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func schemaFamilies(fam, src, dst string) []int { return routing.RuleFamilies(fam, src, dst) }

// A lookup to a table whose only default is a tunnel falls through when the tunnel goes.
func TestFailOpenWarning(t *testing.T) {
	const tableID = "01J00000000000000000000000"
	rows := func(action string) []cfgRow {
		return []cfgRow{r(table, map[string]any{"name": "t1"}), r("/interface/gre", map[string]any{"name": "g0", "remote-address": "198.51.100.1"}),
			r(route, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"g0"}, "routing-table": tableID}),
			r(rule, map[string]any{"table": tableID, "action": action})}
	}
	if !has(problems(t, rows("lookup")...), "W-RULE-FAILOPEN", "") {
		t.Errorf("a lookup to a tunnel's table: %v", problems(t, rows("lookup")...))
	}
	if has(problems(t, rows("lookup-only-in-table")...), "W-RULE-FAILOPEN", "") {
		t.Errorf("lookup-only is the fix, and got the warning")
	}
}

// A-1750: ra-default-check can't go with the kernel's own advertised default, which no check takes
// out, nor on a PPP session, whose IPv6 default has its own check. The near misses: accept-ra-defrtr
// left unset or set to no, and an Ethernet interface.
func TestRADefaultCheckSettings(t *testing.T) {
	const checkID = "01J00000000000000000000000"
	ck := r(check, map[string]any{"name": "c", "target": "2001:db8:fa::1", "gateway": "fe80::1", "source-interface": "wan"})
	set := func(f map[string]any) cfgRow {
		f["ra-default-check"] = checkID
		return r("/ipv6/settings/interface", f)
	}
	for _, c := range []struct {
		name       string
		rows, near []cfgRow
	}{
		{"the kernel's default on too", []cfgRow{ck, set(map[string]any{"interface": "wan", "accept-ra": "2", "accept-ra-defrtr": true})},
			[]cfgRow{ck, set(map[string]any{"interface": "wan", "accept-ra": "2", "accept-ra-defrtr": false})}},
		{"the kernel's default left to follow accept-ra", []cfgRow{ck, set(map[string]any{"interface": "wan", "accept-ra": "2", "accept-ra-defrtr": true})},
			[]cfgRow{ck, set(map[string]any{"interface": "wan", "accept-ra": "2"})}},
		{"on a PPP session", []cfgRow{ck, r("/interface/pppoe-client", map[string]any{"name": "wan", "interface": "eth1", "user": "u"}), set(map[string]any{"interface": "wan"})},
			[]cfgRow{ck, r("/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "eth1", "user": "u"}), set(map[string]any{"interface": "wan"})}},
	} {
		if !has(problems(t, c.rows...), "E-SET-RACHECK", "") {
			t.Errorf("%s: no E-SET-RACHECK: %v", c.name, problems(t, c.rows...))
		}
		if has(problems(t, c.near...), "E-SET-RACHECK", "") {
			t.Errorf("%s: the near miss got E-SET-RACHECK", c.name)
		}
	}
}

// Three values that passed validation and reached the kernel as something else.
func TestRealmAndUIDRange(t *testing.T) {
	for _, c := range []struct {
		name         string
		code, rule   string
		fires, quiet []cfgRow
	}{
		{"a route realm above 65535", "E-ROUTE-REALM", "range",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "realm": "70000"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "realm": "65535"})}},
		{"a route destination realm above 65535", "E-ROUTE-REALM", "range",
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "realm": "2/65536"})},
			[]cfgRow{r(route, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"wan"}, "realm": "2/5"})}},
		{"a rule realm above 65535", "E-RULE-REALM", "range",
			[]cfgRow{r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24", "realm": "70000"})},
			[]cfgRow{r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24", "realm": "7"})}},
		{"a rule realm with an IPv6 address", "E-RULE-REALM", "ipv4-only",
			[]cfgRow{r(rule, map[string]any{"table": "main", "src-address": "2001:db8::/32", "realm": "7"})},
			[]cfgRow{r(rule, map[string]any{"table": "main", "src-address": "192.0.2.0/24", "realm": "7"})}},
		{"a rule realm with no address, which is both families", "E-RULE-REALM", "ipv4-only",
			[]cfgRow{r(rule, map[string]any{"table": "main", "realm": "7"})},
			[]cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv4", "realm": "7"})}},
		{"a rule realm with family ipv6", "E-RULE-REALM", "ipv4-only",
			[]cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv6", "realm": "7"})},
			[]cfgRow{r(rule, map[string]any{"table": "main", "family": "ipv4", "realm": "7"})}},
		{"a uid range ending at the kernel's no user", "E-RULE-UID", "range",
			[]cfgRow{r(rule, map[string]any{"table": "main", "uid-range": "1000-4294967295"})},
			[]cfgRow{r(rule, map[string]any{"table": "main", "uid-range": "1000-4294967294"})}},
	} {
		if ps := problems(t, c.fires...); !has(ps, c.code, c.rule) {
			t.Errorf("%s: no %s %s in %v", c.name, c.code, c.rule, ps)
		}
		if ps := problems(t, c.quiet...); has(ps, c.code, "") {
			t.Errorf("%s, near miss: %v", c.name, ps)
		}
	}
}
