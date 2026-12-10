package services_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// Rows go through each field's real type, so a value here has passed its own check.
type cfgRow struct {
	path   string
	id     string
	fields map[string]any
}

type m = map[string]any

func build(t *testing.T, rows []cfgRow) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		if o == nil {
			t.Fatalf("no object %s", c.path)
		}
		id := c.id
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			rw = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range c.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.path, name)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", c.path, name, v, err)
			}
			rw = rw.With(name, val)
		}
		b.Put(c.path, rw)
	}
	return b.Done()
}

func problems(t *testing.T, rows ...cfgRow) []schema.Problem {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := build(t, rows)
	return append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "test")...)
}

func codes(ps []schema.Problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}

func want(t *testing.T, what string, ps []schema.Problem, code string, present bool) {
	t.Helper()
	if got := slices.Contains(codes(ps), code); got != present {
		t.Errorf("%s: %s present %v, want %v: %v", what, code, got, present, ps)
	}
}

const (
	iotID = "01J00000000000000000000Z01"
	lanID = "01J00000000000000000000Z02"
)

func relay(f m) cfgRow {
	r := m{"name": "cast", "from": []string{"iot"}, "to": []string{"lan"}, "services": []string{"_googlecast._tcp"}}
	for k, v := range f {
		r[k] = v
	}
	return cfgRow{path: "/ip/mdns-relay", fields: r}
}

func zones() []cfgRow {
	return []cfgRow{
		{path: "/firewall/zone", id: iotID, fields: m{"name": "IOT", "interfaces": []string{"iot"}}},
		{path: "/firewall/zone", id: lanID, fields: m{"name": "LAN", "interfaces": []string{"lan"}}},
	}
}

func mdnsRules() []cfgRow {
	return []cfgRow{
		{path: "/firewall/rule", fields: m{"from": iotID, "to": "self", "dst-service": []string{"mdns"}}},
		{path: "/firewall/rule", fields: m{"from": lanID, "to": "self", "dst-service": []string{"mdns"}}},
	}
}

func TestMDNSRelayValidation(t *testing.T) {
	ok := append(zones(), mdnsRules()...)
	// Only the relay's own codes count: every box has NTP's no-source notice, for one.
	for _, p := range problems(t, append(ok, relay(nil))...) {
		if strings.Contains(p.Code, "MDNS") {
			t.Fatalf("the near miss has %v", p)
		}
	}
	want(t, "an interface on both sides", problems(t, append(ok, relay(m{"to": []string{"lan", "iot"}}))...), "E-MDNS-1", true)
	for _, bad := range []string{"googlecast", "_googlecast._sctp", "_-x._tcp", "_a--b._tcp", "_abcdefghijklmnop._tcp"} {
		want(t, "type "+bad, problems(t, append(ok, relay(m{"services": []string{bad}}))...), "E-MDNS-2", true)
	}
	want(t, "a 15-letter type", problems(t, append(ok, relay(m{"services": []string{"_abcdefghijklmno._udp"}}))...), "E-MDNS-2", false)
	want(t, "an unknown alias", problems(t, append(ok, relay(m{"from-address": []string{"nosuch"}}))...), "E-MDNS-3", true)
	alias := func(typ string) cfgRow {
		return cfgRow{path: "/firewall/alias-list", fields: m{"name": "tvs", "type": typ}}
	}
	want(t, "a url alias", problems(t, append(append(ok, alias("url-import")), relay(m{"from-address": []string{"tvs"}}))...), "E-MDNS-3", true)
	want(t, "a host alias", problems(t, append(append(ok, alias("host")), relay(m{"from-address": []string{"tvs", "2001:db8::/64", "192.0.2.7"}}))...), "E-MDNS-3", false)
	long := ""
	for len(long) < 64 {
		long += "x"
	}
	want(t, "a pattern too long", problems(t, append(ok, relay(m{"instance-name": []string{long}}))...), "E-MDNS-4", true)

	// W-MDNS-1: no zone, a zone with nothing to self, a rule narrowed by source, a rule for another
	// port, against a rule for mdns, any rule, or an accepting pair.
	want(t, "no zone", problems(t, append(mdnsRules(), relay(nil))...), "W-MDNS-1", true)
	want(t, "no rule to self", problems(t, append(zones(), relay(nil))...), "W-MDNS-1", true)
	narrowed := append(zones(), cfgRow{path: "/firewall/rule", fields: m{"from": iotID, "to": "self", "dst-service": []string{"mdns"}, "src-address": []string{"192.0.2.9"}}}, mdnsRules()[1])
	want(t, "a narrowed rule", problems(t, append(narrowed, relay(nil))...), "W-MDNS-1", true)
	port := append(zones(), cfgRow{path: "/firewall/rule", fields: m{"from": iotID, "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"53"}}}, mdnsRules()[1])
	want(t, "a rule for port 53", problems(t, append(port, relay(nil))...), "W-MDNS-1", true)
	port[2] = cfgRow{path: "/firewall/rule", fields: m{"from": iotID, "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"5000-6000"}}}
	want(t, "a rule for a range with 5353", problems(t, append(port, relay(nil))...), "W-MDNS-1", false)
	pair := append(zones(), cfgRow{path: "/firewall/policy", fields: m{"from": iotID, "to": "self", "default-action": "accept"}}, mdnsRules()[1])
	want(t, "an accepting pair", problems(t, append(pair, relay(nil))...), "W-MDNS-1", false)

	// W-MDNS-2: a masquerade's out-interface, or a default route's.
	nat := cfgRow{path: "/firewall/nat", fields: m{"action": "masquerade", "out-interface": "iot"}}
	want(t, "a masquerade out of iot", problems(t, append(append(ok, nat), relay(nil))...), "W-MDNS-2", true)
	route := cfgRow{path: "/ipv6/route", fields: m{"dst-address": "::/0", "gateway": []string{"fe80::1%lan"}}}
	want(t, "a default route out of lan", problems(t, append(append(ok, route), relay(nil))...), "W-MDNS-2", true)
	other := cfgRow{path: "/ipv6/route", fields: m{"dst-address": "2001:db8:9::/48", "gateway": []string{"fe80::1%lan"}}}
	want(t, "another route out of lan", problems(t, append(append(ok, other), relay(nil))...), "W-MDNS-2", false)

	want(t, "any", problems(t, append(ok, relay(m{"services": []string{"any"}}))...), "W-MDNS-3", true)

	// W-MDNS-4: two rules into lan from different sets, against the same set twice.
	two := append(ok, relay(nil), relay(m{"name": "cast2", "from": []string{"iot2"}}))
	want(t, "two sets into lan", problems(t, two...), "W-MDNS-4", true)
	same := append(ok, relay(nil), relay(m{"name": "cast2", "services": []string{"_googlecast._tcp", "_airplay._tcp"}}))
	want(t, "the same set twice", problems(t, same...), "W-MDNS-4", false)
}

// A host alias whose entry names an alias is refused when the names lead
// back to it, and a hostname the relay can't look up is warned about.
func TestMDNSAliasCycleAndHostname(t *testing.T) {
	ok := append(zones(), mdnsRules()...)
	alias := func(name string, entries ...string) cfgRow {
		f := m{"name": name, "type": "host"}
		if len(entries) > 0 {
			f["entries"] = entries
		}
		return cfgRow{path: "/firewall/alias-list", fields: f}
	}
	entry := func(a, addr string) cfgRow {
		return cfgRow{path: "/firewall/alias-list/entry", fields: m{"alias": a, "address": addr}}
	}
	use := m{"from-address": []string{"printers"}}
	self := append(append(ok, alias("printers"), entry("printers", "printers")), relay(use))
	want(t, "an entry naming its own alias", problems(t, self...), "E-MDNS-3", true)
	cyc := append(append(ok, alias("printers"), alias("tvs"), entry("printers", "tvs"), entry("tvs", "printers")), relay(use))
	want(t, "two aliases naming each other", problems(t, cyc...), "E-MDNS-3", true)
	viaField := append(append(ok, alias("printers", "printers")), relay(use))
	want(t, "the entries field naming its alias", problems(t, viaField...), "E-MDNS-3", true)
	// Near misses: addresses, v4 and v6, and a range; and a hostname that leads nowhere.
	good := append(append(ok, alias("printers", "192.0.2.10-192.0.2.20", "2001:db8::7"), entry("printers", "192.0.2.5")), relay(use))
	want(t, "addresses and a range, cycle", problems(t, good...), "E-MDNS-3", false)
	want(t, "addresses and a range, hostname", problems(t, good...), "W-MDNS-5", false)
	host := append(append(ok, alias("printers", "printer1.example")), relay(use))
	want(t, "a hostname, warned", problems(t, host...), "W-MDNS-5", true)
	want(t, "a hostname, not a cycle", problems(t, host...), "E-MDNS-3", false)
}
