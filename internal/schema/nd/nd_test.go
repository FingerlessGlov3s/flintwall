package nd_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

type row struct {
	path, id string
	fields   map[string]any
}

func codes(t *testing.T, rows ...row) map[string]bool {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for _, r := range rows {
		o := reg.Object(r.path)
		x := schema.NewRow(r.id, "")
		for k, v := range r.fields {
			if v == nil {
				continue
			}
			nv, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", r.path, k, v, err)
			}
			x = x.With(k, nv)
		}
		b.Put(r.path, x)
	}
	out := map[string]bool{}
	for _, p := range schema.ValidateRows(reg, b.Done()) {
		out[p.Code] = true
	}
	return out
}

var lanV6 = row{"/ipv6/address", "a1", map[string]any{"address": "2001:db8:5:1::1/64", "interface": "lan0"}}

func nd(f map[string]any) row {
	m := map[string]any{"interface": "lan0", "dns": []any{"2001:db8:5:1::1"}}
	for k, v := range f {
		m[k] = v
	}
	return row{"/ipv6/nd", "n1", m}
}

// Each rule with a case that fires and a near miss that doesn't.
func TestRules(t *testing.T) {
	for _, c := range []struct {
		name     string
		code     string
		fire, ok []row
	}{
		{"two entries", "E-ND-1", []row{nd(nil), {"/ipv6/nd", "n2", map[string]any{"interface": "lan0"}}}, []row{nd(nil), {"/ipv6/nd", "n2", map[string]any{"interface": "lan1"}}}},
		{"min above 0.75 max", "E-ND-2", []row{nd(map[string]any{"ra-interval": "80-100"})}, []row{nd(map[string]any{"ra-interval": "75-100"})}},
		{"max too small", "E-ND-2", []row{nd(map[string]any{"ra-interval": "3-3"})}, []row{nd(map[string]any{"ra-interval": "3-4"})}},
		{"lifetime below max", "E-ND-3", []row{nd(map[string]any{"ra-interval": "30-100", "ra-lifetime": 99})}, []row{nd(map[string]any{"ra-interval": "30-100", "ra-lifetime": 100})}},
		{"mtu below 1280", "E-ND-4", []row{nd(map[string]any{"mtu": 1279})}, []row{nd(map[string]any{"mtu": 1280})}},
		{"route to no pool", "E-ND-5", []row{nd(map[string]any{"route": []any{"isp"}})}, []row{nd(map[string]any{"route": []any{"isp"}}), {"/ipv6/pool", "p", map[string]any{"name": "isp"}}}},
		{"dns from no pool", "E-ND-6", []row{nd(map[string]any{"dns": []any{"lan0@isp"}})}, []row{nd(map[string]any{"dns": []any{"lan0@isp"}}), {"/ipv6/pool", "p", map[string]any{"name": "isp"}}}},
		{"dns interface with two", "E-ND-6", []row{nd(map[string]any{"dns": []any{"lan0"}}), lanV6, {"/ipv6/address", "a2", map[string]any{"address": "fd00:db8:5:1::1/64", "interface": "lan0"}}}, []row{nd(map[string]any{"dns": []any{"lan0"}}), lanV6}},
		{"pref64 length", "E-ND-7", []row{nd(map[string]any{"pref64": "64:ff9b::/80"})}, []row{nd(map[string]any{"pref64": "64:ff9b::/96"})}},
		{"portal not https", "E-ND-8", []row{nd(map[string]any{"captive-portal-url": "http://portal.example.net/"})}, []row{nd(map[string]any{"captive-portal-url": "https://portal.example.net/"})}},
		{"dns lifetime short", "W-ND-1", []row{nd(map[string]any{"ra-interval": "30-100", "dns-lifetime": 299})}, []row{nd(map[string]any{"ra-interval": "30-100", "dns-lifetime": 300})}},
		{"M flag with no server", "W-ND-2", []row{nd(map[string]any{"managed-address-configuration": true})}, []row{nd(nil)}},
		{"no dns", "W-ND-4", []row{nd(map[string]any{"dns": nil})}, []row{nd(nil)}},
		{"pref64 needs nat64 elsewhere", "W-ND-5", []row{nd(map[string]any{"pref64": "64:ff9b::/96"})}, []row{nd(nil)}},
		{"prefix and pool", "E-NDP-1", []row{nd(nil), {"/ipv6/pool", "p", map[string]any{"name": "isp"}}, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "from-pool": "isp"}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}}},
		{"preferred above valid", "E-NDP-2", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "preferred-lifetime": 600, "valid-lifetime": 599}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "preferred-lifetime": 600, "valid-lifetime": 600}}}},
		{"twice", "E-NDP-3", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}, {"/ipv6/nd/prefix", "y", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}, {"/ipv6/nd/prefix", "y", map[string]any{"interface": "lan1", "prefix": "2001:db8:5:1::/64"}}}},
		{"no pool", "E-NDP-4", []row{nd(nil), {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "from-pool": "isp"}}},
			[]row{nd(nil), {"/ipv6/pool", "p", map[string]any{"name": "isp"}}, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "from-pool": "isp"}}}},
		{"not on interface", "W-NDP-1", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:6:1::/64"}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}}},
		{"autonomous not 64", "W-NDP-2", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5::/48"}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5::/48", "autonomous": false}}}},
		{"flush with no last RA", "W-ND-8", []row{nd(map[string]any{"dns-flush-on-exit": true})}, []row{nd(map[string]any{"dns-flush-on-exit": true, "remove-adv-on-exit": true})}},
		{"deprecate-on-exit with no last RA", "W-NDP-5", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "deprecate-on-exit": true}}},
			[]row{nd(map[string]any{"remove-adv-on-exit": true}), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "deprecate-on-exit": true}}}},
		{"ra source not link-local", "E-ND-9", []row{nd(map[string]any{"ra-src-address": []any{"2001:db8:5:1::1"}})}, []row{nd(map[string]any{"ra-src-address": []any{"fe80::99"}})}},
		{"unrestricted with no clients", "W-ND-7", []row{nd(map[string]any{"unrestricted-unicast": true})}, []row{nd(map[string]any{"unrestricted-unicast": true, "clients": []any{"fe80::5"}})}},
		{"P flag with no delegation", "W-NDP-4", []row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "dhcp6-pd-preferred": true}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}}},
		{"no nd", "W-NDP-3", []row{lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}},
			[]row{nd(nil), lanV6, {"/ipv6/nd/prefix", "x", map[string]any{"interface": "lan0", "prefix": "2001:db8:5:1::/64"}}}},
	} {
		if !codes(t, c.fire...)[c.code] {
			t.Errorf("%s: no %s", c.name, c.code)
		}
		if codes(t, c.ok...)[c.code] {
			t.Errorf("%s: %s on the near miss", c.name, c.code)
		}
	}
}

// A dnssl entry is written into radvd's config as `DNSSL <entries> {`, so one that is not a
// domain name (spaces, braces, semicolons, newlines, a label over 63 bytes) must not commit.
func TestDNSSLEntriesAreDomainNames(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	ty := reg.Object("/ipv6/nd").Field("dnssl").Type
	for _, bad := range []string{
		"a b", "x}", "example.net { AdvDNSSLLifetime 0; }; interface eth9 {", "a;b", "a\nb", "a\"b", "-a.example.net", "",
		strings.Repeat("a", 64) + ".example.net",
	} {
		if _, err := ty.Normalize([]any{bad}); err == nil {
			t.Errorf("dnssl %q was accepted", bad)
		}
	}
	// Controls: ordinary search domains still commit.
	for _, ok := range []string{"example.net", "lan.example.net", "a-b.example.net", strings.Repeat("a", 63) + ".example.net"} {
		if _, err := ty.Normalize([]any{ok}); err != nil {
			t.Errorf("dnssl %q refused: %v", ok, err)
		}
	}
}

// RFC 4861 6.2.1 limits MaxRtrAdvInterval to 4-1800 s and AdvDefaultLifetime to 0 or
// MaxRtrAdvInterval-9000 s, and radvd refuses a file that exceeds them.
func TestRATimersWithinRFC4861(t *testing.T) {
	for _, c := range []struct {
		name string
		f    map[string]any
		code string
		fire bool
	}{
		{"max 1801", map[string]any{"ra-interval": "1000-1801"}, "E-ND-2", true},
		{"max 1800", map[string]any{"ra-interval": "1000-1800"}, "E-ND-2", false},
		{"lifetime 9001", map[string]any{"ra-lifetime": 9001}, "E-ND-3", true},
		{"lifetime 9000", map[string]any{"ra-lifetime": 9000}, "E-ND-3", false},
		{"lifetime 0", map[string]any{"ra-lifetime": 0}, "E-ND-3", false},
	} {
		if got := codes(t, nd(c.f))[c.code]; got != c.fire {
			t.Errorf("%s: %s = %v, want %v", c.name, c.code, got, c.fire)
		}
	}
}
