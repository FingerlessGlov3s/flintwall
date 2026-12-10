package ppp_test

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pppschema "flintwall.org/flintwall/internal/schema/ppp"
)

func l2tpProblems(t *testing.T, f map[string]any) []string {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/interface/l2tp-client")
	rw := schema.NewRow("01J00000000000000000000001", "")
	for k, v := range f {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		rw = rw.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put("/interface/l2tp-client", rw)
	cfg := b.Done()
	var codes []string
	for _, p := range append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...) {
		codes = append(codes, p.Code)
	}
	return codes
}

// W-L2TP-5: the default MTU over an IPv6 underlay is too big for a 1500 path, and 1440 isn't.
// IPv4 with the default is the control.
func TestL2TPMTUOverIPv6Warns(t *testing.T) {
	base := func(to string, extra map[string]any) map[string]any {
		f := map[string]any{"name": "l2tp0", "connect-to": to, "underlay-interface": "wan0"}
		for k, v := range extra {
			f[k] = v
		}
		return f
	}
	// The default follows the family (A-730), so it never warns; an explicit 1450 over IPv6 does.
	if c := l2tpProblems(t, base("2001:db8::1", nil)); slices.Contains(c, "W-L2TP-5") {
		t.Errorf("the default MTU over IPv6: %v", c)
	}
	if c := l2tpProblems(t, base("2001:db8::1", map[string]any{"max-mtu": 1450})); !slices.Contains(c, "W-L2TP-5") {
		t.Errorf("1450 over IPv6: %v", c)
	}
	if c := l2tpProblems(t, base("l2tp.example.net", map[string]any{"connect-family": "ipv6", "max-mru": 1500})); !slices.Contains(c, "W-L2TP-5") {
		t.Errorf("a name, IPv6 only, 1500: %v", c)
	}
	if c := l2tpProblems(t, base("2001:db8::1", map[string]any{"max-mtu": 1440, "max-mru": 1440})); slices.Contains(c, "W-L2TP-5") {
		t.Errorf("1440 over IPv6: %v", c)
	}
	if c := l2tpProblems(t, base("192.0.2.1", nil)); slices.Contains(c, "W-L2TP-5") {
		t.Errorf("the default over IPv4: %v", c)
	}
}

// A strict underlay is the default with an underlay-* setting (A-751): underlay-fallback=yes puts the
// route back in underlay-table, and a client with no underlay-* setting has none. underlay-table set
// beside a strict underlay is warned about, as it isn't used; with fallback it's the control.
func TestStrictUnderlayIsTheDefault(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/interface/l2tp-client")
	get := func(f map[string]any) func(string) schema.Value {
		return func(name string) schema.Value {
			if v, ok := f[name]; ok {
				val, err := o.Field(name).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s=%v: %v", name, v, err)
				}
				return val
			}
			if fd := o.Field(name); fd != nil {
				return fd.DefaultValue()
			}
			return schema.Value{}
		}
	}
	for _, c := range []struct {
		name   string
		f      map[string]any
		strict bool
		mode   string
	}{
		{"a gateway", map[string]any{"name": "l2tp0", "underlay-gateway": "198.51.100.34"}, true, "strict, table underlay-l2tp0"},
		{"an interface, IPv6", map[string]any{"name": "l2tp0", "underlay-interface": "wan2", "connect-to": "2001:db8:c3::2"}, true, "strict, table underlay-l2tp0"},
		{"fallback", map[string]any{"name": "l2tp0", "underlay-gateway": "198.51.100.34", "underlay-fallback": true}, false, "fallback, table main"},
		{"no underlay", map[string]any{"name": "l2tp0"}, false, "off"},
	} {
		if got := pppschema.StrictUnderlay(get(c.f)); got != c.strict {
			t.Errorf("%s: strict %v, wanted %v", c.name, got, c.strict)
		}
		if got := pppschema.UnderlayMode(get(c.f), nil); got != c.mode {
			t.Errorf("%s: underlay-mode %q, wanted %q", c.name, got, c.mode)
		}
	}
	base := map[string]any{"name": "l2tp0", "connect-to": "198.51.100.100", "user": "u", "underlay-interface": "wan2", "underlay-table": "main"}
	if p := l2tpProblems(t, base); !slices.Contains(p, "W-L2TP-6") {
		t.Errorf("underlay-table beside a strict underlay: %v", p)
	}
	base["underlay-fallback"] = true
	if p := l2tpProblems(t, base); slices.Contains(p, "W-L2TP-6") {
		t.Errorf("underlay-table with fallback: %v", p)
	}
}

// underlay-<name> is the strict underlay's own table, so no configured table may be called that.
func TestUnderlayTableNamesAreKept(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"underlay-l2tp0": true, "return-wan1-ipv4": true, "lte": false, "my-underlay": false} {
		o := reg.Object("/routing/table")
		v, _ := o.Field("name").Type.Normalize(name)
		b := schema.EmptyConfig().Edit()
		b.Put(o.Path, schema.NewRow("01J00000000000000000000001", "").With("name", v))
		cfg := b.Done()
		got := false
		for _, p := range schema.ValidateRows(reg, cfg) {
			got = got || p.Code == "E-TABLE-MANAGED"
		}
		if got != want {
			t.Errorf("a table named %s: refused %v, wanted %v", name, got, want)
		}
	}
}

func pppoeProblems(t *testing.T, f map[string]any) []string {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/interface/pppoe-client")
	rw := schema.NewRow("01J00000000000000000000001", "")
	for k, v := range f {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		rw = rw.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put("/interface/pppoe-client", rw)
	cfg := b.Done()
	var codes []string
	for _, p := range append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...) {
		codes = append(codes, p.Code)
	}
	return codes
}

// The default allow is mschap2 and chap, so a default client raises no PAP warning, and
// choosing PAP raises one on each client type (W-PPP-8 on PPPoE, W-L2TP-3 on L2TP, which has no
// encryption). The default's value is read from the field, against the list written here.
func TestDefaultAllowIsStrongAndPAPWarns(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		f := reg.Object(path).Field("allow")
		d, err := f.Type.Normalize(f.Default)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, it := range d.Items() {
			got = append(got, it.Str())
		}
		if !slices.Equal(got, []string{"mschap2", "chap"}) {
			t.Errorf("%s: default allow is %v, want [mschap2 chap]", path, got)
		}
	}
	has := func(codes []string, c string) bool { return slices.Contains(codes, c) }
	pe := map[string]any{"name": "ppp0", "interface": "eth1"}
	l2 := map[string]any{"name": "tun0", "connect-to": "192.0.2.1"}
	l26 := map[string]any{"name": "tun0", "connect-to": "2001:db8::1"}
	with := func(m map[string]any, allow ...any) map[string]any {
		o := map[string]any{"allow": allow}
		for k, v := range m {
			o[k] = v
		}
		return o
	}
	if c := pppoeProblems(t, pe); has(c, "W-PPP-8") {
		t.Errorf("default PPPoE warned of PAP: %v", c)
	}
	if !has(pppoeProblems(t, with(pe, "chap", "pap")), "W-PPP-8") {
		t.Error("PPPoE with pap allowed didn't warn")
	}
	if has(pppoeProblems(t, with(pe, "mschap2", "mschap1", "chap")), "W-PPP-8") {
		t.Error("PPPoE with mschap1 and no pap warned of PAP")
	}
	for _, m := range []map[string]any{l2, l26} {
		if c := l2tpProblems(t, m); has(c, "W-L2TP-3") || has(c, "W-PPP-8") {
			t.Errorf("default L2TP warned of PAP: %v", c)
		}
		if !has(l2tpProblems(t, with(m, "chap", "pap")), "W-L2TP-3") {
			t.Errorf("L2TP %v with pap allowed didn't warn", m["connect-to"])
		}
	}
}

// E-PPP-1: a family that is off can't have the routes of that family turned on, and can have them
// explicitly off (an explicit false is the same as saying nothing is routed). The routes on is the
// deny, the explicit false the near miss, and the other family's routes are the control.
func TestFamilyOffAcceptsExplicitFalseRoutes(t *testing.T) {
	base := func(extra map[string]any) map[string]any {
		f := map[string]any{"name": "l2tp0", "connect-to": "192.0.2.1", "underlay-interface": "wan0"}
		for k, v := range extra {
			f[k] = v
		}
		return f
	}
	cases := []struct {
		name  string
		extra map[string]any
		want  bool
	}{
		{"use-ipv6 no, add-default-route6 on", map[string]any{"use-ipv6": "no", "add-default-route6": true}, true},
		{"use-ipv6 no, add-default-route6 explicitly false", map[string]any{"use-ipv6": "no", "add-default-route6": false}, false},
		{"use-ipv6 no, nothing said", map[string]any{"use-ipv6": "no"}, false},
		{"use-ipv4 no, add-default-route on", map[string]any{"use-ipv4": "no", "add-default-route": true}, true},
		{"use-ipv4 no, add-default-route explicitly false", map[string]any{"use-ipv4": "no", "add-default-route": false}, false},
		{"use-ipv4 no, IPv6's route on, as the control", map[string]any{"use-ipv4": "no", "add-default-route": false, "add-default-route6": true}, false},
	}
	for _, c := range cases {
		if got := slices.Contains(l2tpProblems(t, base(c.extra)), "E-PPP-1"); got != c.want {
			t.Errorf("%s: E-PPP-1 %v, want %v", c.name, got, c.want)
		}
	}
}

// NETDEV-RINGS-1: a PPPoE client's port and an L2TP client's underlay interface are in the ring check
// too. Neither name can be a VLAN's parent today (that is refused as a reference), but a ring through
// them is E-IF-LOOP all the same, so a schema change that lets one be named can't open one. IPv6
// does not change the check, which is on names, and the second case of each pair runs it with an
// IPv6 server and address on the clients. The control of each is the same rows with the ring broken.
func TestPPPClientsAreInTheRingCheck(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	codes := func(rows ...[2]any) []string {
		b := schema.EmptyConfig().Edit()
		for i, r := range rows {
			path, fields := r[0].(string), r[1].(map[string]any)
			o := reg.Object(path)
			rw := schema.NewRow("01J"+strings.Repeat("0", 22)+string(rune('A'+i)), "")
			for k, v := range fields {
				val, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s=%v: %v", path, k, v, err)
				}
				rw = rw.With(k, val)
			}
			b.Put(path, rw)
		}
		cfg := b.Done()
		var out []string
		for _, p := range append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...) {
			out = append(out, p.Code)
		}
		return out
	}
	vlan := func(parent string) [2]any {
		return [2]any{"/interface/vlan", map[string]any{"name": "v1", "parent": parent, "vlan-id": 5}}
	}
	eth := [2]any{"/interface/ethernet", map[string]any{"default-name": "eth0"}}
	for _, c := range []struct {
		name      string
		bad, good [][2]any
	}{
		{"a PPPoE client on a VLAN that sits on it",
			[][2]any{{"/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "v1", "user": "u"}}, vlan("ppp0")},
			[][2]any{{"/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "v1", "user": "u"}}, vlan("eth0"), eth}},
		{"a PPPoE client on itself",
			[][2]any{{"/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "ppp0", "user": "u"}}},
			[][2]any{{"/interface/pppoe-client", map[string]any{"name": "ppp0", "interface": "eth0", "user": "u"}}, eth}},
		{"an L2TP client over IPv4 on a VLAN that sits on it",
			[][2]any{{"/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "192.0.2.1", "underlay-interface": "v1", "user": "u"}}, vlan("l2tp0")},
			[][2]any{{"/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "192.0.2.1", "underlay-interface": "v1", "user": "u"}}, vlan("eth0"), eth}},
		{"an L2TP client over IPv6 on a VLAN that sits on it",
			[][2]any{{"/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "2001:db8::1", "underlay-interface": "v1", "user": "u"}}, vlan("l2tp0")},
			[][2]any{{"/interface/l2tp-client", map[string]any{"name": "l2tp0", "connect-to": "2001:db8::1", "underlay-interface": "v1", "user": "u"}}, vlan("eth0"), eth}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := codes(c.bad...); !slices.Contains(got, "E-IF-LOOP") {
				t.Errorf("E-IF-LOOP didn't fire: %v", got)
			}
			if got := codes(c.good...); slices.Contains(got, "E-IF-LOOP") {
				t.Errorf("E-IF-LOOP fired on the control: %v", got)
			}
		})
	}
}
