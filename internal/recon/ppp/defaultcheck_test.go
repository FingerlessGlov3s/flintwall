package ppp

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// A session's defaults carry the check its row names, on each family, so a check can take
// out the default of a session that stays up while what's past it is dead. The control is a session
// with no check named, whose defaults carry none.
func TestPPPDefaultsCarryTheirCheck(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(pschema.PPPoEPath)
	const checked, plain, chk4, chk6 = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C", "01J0000000000000000000000D"
	b := schema.EmptyConfig().Edit()
	ck := reg.Object("/routing/check")
	for id, f := range map[string]map[string]any{chk4: {"name": "far4", "target": "198.51.100.250"}, chk6: {"name": "far6", "target": "2001:db8:fa::250"}} {
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := ck.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, val)
		}
		b.Put("/routing/check", r)
	}
	for id, f := range map[string]map[string]any{
		checked: {"name": "ppp0", "interface": "eth1", "user": "u", "add-default-route": true, "add-default-route6": true, "default-route-check": chk4, "default-route6-check": chk6},
		plain:   {"name": "ppp1", "interface": "eth2", "user": "u", "add-default-route": true, "add-default-route6": true},
	} {
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, val)
		}
		b.Put(pschema.PPPoEPath, r)
	}
	cfg := b.Done()
	rt := wan.New(reg, nil, nil)
	s := &Subsystem{rt: rt, clients: map[string]*client{}}
	for _, id := range []string{checked, plain} {
		a := NewAttempt(KindPPPoE)
		a.IPCP, a.IPv6CP = "opened", "opened"
		s.clients[id] = &client{spec: Spec{ID: id, Kind: KindPPPoE, Path: pschema.PPPoEPath}, att: a}
		rec := s.rec.client(id, id)
		rec.Current = &Session{}
		rec.Env = map[string]string{"IPLOCAL": "198.51.100.66", "LLREMOTE": "fe80::1"}
	}
	rt.Add(s)
	layer := rt.Layer(cfg, nil, true)
	for _, c := range []struct{ id, fam, want string }{{checked, "v4", chk4}, {checked, "v6", chk6}, {plain, "v4", ""}, {plain, "v6", ""}} {
		path := map[string]string{"v4": "/ip/route", "v6": "/ipv6/route"}[c.fam]
		r, ok := layer.Rows[schema.RowKey{Path: path, ID: "ppp-" + c.id + "-" + c.fam}]
		if !ok {
			t.Errorf("%s %s: no default row", c.id, c.fam)
			continue
		}
		if got := r.Get("check").Str(); got != c.want {
			t.Errorf("%s %s: check %q, want %q", c.id, c.fam, got, c.want)
		}
	}
}
