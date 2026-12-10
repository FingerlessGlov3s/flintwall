package ppp

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// The underlay route as a dynamic row of /ip/route (the underlay is IPv4 here) is underlay-fallback=yes's only: a strict
// underlay's route is netdev's, in the client's own table, from the address the attempt uses, which
// UnderlayServers gives (A-751). Both families. The control is the fallback client's row in
// underlay-table.
func TestUnderlayRowOnlyWithFallback(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(pschema.L2TPPath)
	const strict4, strict6, fall = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C"
	b := schema.EmptyConfig().Edit()
	for id, f := range map[string]map[string]any{
		strict4: {"name": "l2tp4", "connect-to": "lns.example.net", "user": "u", "underlay-gateway": "198.51.100.34", "underlay-interface": "wan2"},
		strict6: {"name": "l2tp6", "connect-to": "lns.example.net", "user": "u", "underlay-interface": "wan2"},
		fall:    {"name": "l2tpf", "connect-to": "lns.example.net", "user": "u", "underlay-gateway": "198.51.100.34", "underlay-fallback": true},
	} {
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, val)
		}
		b.Put(pschema.L2TPPath, r)
	}
	cfg := b.Done()
	rt := wan.New(reg, nil, nil)
	s := &Subsystem{rt: rt, clients: map[string]*client{}}
	for id, addr := range map[string]string{strict4: "198.51.100.100", strict6: "2001:db8:c3::2", fall: "198.51.100.101"} {
		s.clients[id] = &client{spec: Spec{ID: id, Kind: KindL2TP, Path: pschema.L2TPPath}, notes: map[string]string{"resolved-connect-to": addr}}
	}
	rt.Add(s)
	layer := rt.Layer(cfg, nil, true)
	for _, id := range []string{strict4, strict6} {
		for _, path := range []string{"/ip/route", "/ipv6/route"} {
			if r, ok := layer.Rows[schema.RowKey{Path: path, ID: "ppp-" + id + "-underlay"}]; ok {
				t.Errorf("a strict underlay's route as a row of %s: %v", path, r)
			}
		}
	}
	r, ok := layer.Rows[schema.RowKey{Path: "/ip/route", ID: "ppp-" + fall + "-underlay"}]
	if !ok || r.Get("dst-address").Str() != "198.51.100.101/32" || r.Get("routing-table").Str() != "main" {
		t.Errorf("the fallback's route: %v, %v", r, ok)
	}
	got := s.UnderlayServers()
	want := map[string]netip.Addr{strict4: netip.MustParseAddr("198.51.100.100"), strict6: netip.MustParseAddr("2001:db8:c3::2"), fall: netip.MustParseAddr("198.51.100.101")}
	if len(got) != len(want) {
		t.Errorf("servers %v, wanted %v", got, want)
	}
	for id, a := range want {
		if got[id] != a {
			t.Errorf("%s: server %v, wanted %v", id, got[id], a)
		}
	}
}
