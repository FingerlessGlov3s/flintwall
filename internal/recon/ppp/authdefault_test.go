package ppp

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// A default client offers the strong methods only. pppd is told to refuse PAP (the
// password in clear) and MS-CHAPv1, and not to refuse CHAP or MS-CHAPv2, so a peer that offers
// either of those still gets a login. The expected flags come from pppd's own option names, one
// per method; each client type is checked, and an explicit allow changes them (the control).
func TestDefaultAuthMethods(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	flags := []string{"refuse-mschap-v2", "refuse-mschap", "refuse-chap", "refuse-pap"}
	for _, c := range []struct {
		name, path string
		fields     map[string]any
		allow      []any
		refused    []string
	}{
		{"pppoe default", pschema.PPPoEPath, map[string]any{"name": "ppp0", "interface": "eth1"}, nil, []string{"refuse-mschap", "refuse-pap"}},
		{"l2tp default", pschema.L2TPPath, map[string]any{"name": "tun0", "connect-to": "192.0.2.1"}, nil, []string{"refuse-mschap", "refuse-pap"}},
		{"l2tp default over IPv6", pschema.L2TPPath, map[string]any{"name": "tun0", "connect-to": "2001:db8::1"}, nil, []string{"refuse-mschap", "refuse-pap"}},
		{"pppoe with everything allowed", pschema.PPPoEPath, map[string]any{"name": "ppp0", "interface": "eth1"}, []any{"mschap2", "mschap1", "chap", "pap"}, nil},
		{"pppoe with pap only", pschema.PPPoEPath, map[string]any{"name": "ppp0", "interface": "eth1"}, []any{"pap"}, []string{"refuse-mschap-v2", "refuse-mschap", "refuse-chap"}},
		{"l2tp with mschap1 and pap", pschema.L2TPPath, map[string]any{"name": "tun0", "connect-to": "192.0.2.1"}, []any{"mschap1", "pap"}, []string{"refuse-mschap-v2", "refuse-chap"}},
	} {
		o := reg.Object(c.path)
		r := schema.NewRow("01J00000000000000000000001", "")
		for k, v := range c.fields {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", c.name, k, v, err)
			}
			r = r.With(k, val)
		}
		if c.allow != nil {
			val, err := o.Field("allow").Type.Normalize(c.allow)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With("allow", val)
		}
		cb := schema.EmptyConfig().Edit()
		cb.Put(c.path, r)
		e := &schema.Effective{Registry: reg, Config: cb.Done()}
		rows := e.Rows(c.path)
		if len(rows) != 1 {
			t.Fatalf("%s: %d rows", c.name, len(rows))
		}
		s := SpecOf(c.path, rows[0])
		for _, f := range flags {
			if got, want := slices.Contains(s.Opts, f), slices.Contains(c.refused, f); got != want {
				t.Errorf("%s: %s present=%v, want %v (opts %v)", c.name, f, got, want, s.Opts)
			}
		}
	}
}
