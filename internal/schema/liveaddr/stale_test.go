package liveaddr_test

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

type rowSpec struct {
	path, id string
	f        map[string]any
}

func eff(t *testing.T, rows []rowSpec, dyn schema.Layer) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		id := c.id
		if id == "" {
			id = "01J0000000000000000000" + string(rune('A'+i/26)) + string(rune('A'+i%26))
		}
		r := schema.NewRow(id, "")
		if o.Kind == schema.Singleton {
			r = schema.NewRow(schema.SingletonID, "")
		}
		for k, v := range c.f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", c.path, k, err)
			}
			r = r.With(k, val)
		}
		b.Put(c.path, r)
	}
	return &schema.Effective{Registry: reg, Config: b.Done(), Dynamic: dyn}
}

func entry(alias, addr string) rowSpec {
	return rowSpec{path: "/firewall/alias-list/entry", f: map[string]any{"alias": alias, "address": addr}}
}

func warned(ps []schema.Problem, shown string) bool {
	for _, p := range ps {
		if p.Code == "W-ADDR-1" && p.Shown == shown && p.Severity == schema.SevWarning && p.Message != "" {
			return true
		}
	}
	return false
}

// A literal inside a delegated prefix, and one equal to a client's address, are stale; one outside both
// (the control for each family) is not, and neither is anything inside a static pool's prefix.
func TestStaleLiterals(t *testing.T) {
	piece := "01J000000000000000000PIECE"
	lease := schema.RowKey{Path: "/ip/address", ID: "dhcp4-1"}
	rows := []rowSpec{
		{path: "/ipv6/pool", f: map[string]any{"name": "isp"}},
		{path: "/ipv6/pool", f: map[string]any{"name": "lab", "prefix": "2001:db8:77::/48"}},
		{path: "/ipv6/address", id: piece, f: map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp"}},
		{path: "/ipv6/address", id: "01J000000000000000000PIECF", f: map[string]any{"address": "::1/64", "interface": "lan1", "from-pool": "lab"}},
		entry("a", "2001:db8:5::77"), entry("a", "2001:db8:5:1::77"), entry("a", "2001:db8:6::77"), entry("a", "2001:db8:77:1::5"),
		entry("a", "203.0.113.50"), entry("a", "203.0.113.51"),
		{path: "/firewall/alias-list", f: map[string]any{"name": "n", "type": "network", "entries": []any{"2001:db8:5::/64", "198.51.100.0/24", "203.0.113.50/32"}}},
		{path: "/firewall/alias-list", f: map[string]any{"name": "wide", "type": "network", "entries": []any{"2001:db8:5::/48"}}},
	}
	dyn := schema.Layer{
		Fields: map[schema.RowKey]map[string]schema.LayerValue{
			{Path: "/ipv6/address", ID: piece}:                        {"address": {Value: mustVal(t, "2001:db8:5::1/64"), Owner: "ipv6-pool:isp"}},
			{Path: "/ipv6/address", ID: "01J000000000000000000PIECF"}: {"address": {Value: mustVal(t, "2001:db8:77:1::1/64"), Owner: "ipv6-pool:lab"}},
		},
		Rows:      map[schema.RowKey]schema.Row{lease: schema.NewRow("dhcp4-1", "").With("address", mustVal(t, "203.0.113.50/24")).With("interface", mustVal(t, "wan0"))},
		RowOwners: map[schema.RowKey]string{lease: "dhcp-client:wan0"},
	}
	e := eff(t, rows, dyn)
	h := liveaddr.HeldNow(e, map[netip.Addr]string{netip.MustParseAddr("198.51.100.9"): "ppp0"})
	if len(h.Prefixes) != 1 || h.Prefixes[0] != netip.MustParsePrefix("2001:db8:5::/64") {
		t.Fatalf("delegated prefixes %v: want only the delegated pool's piece", h.Prefixes)
	}
	if _, ok := h.Addrs[netip.MustParseAddr("203.0.113.50")]; !ok || len(h.Addrs) != 2 {
		t.Fatalf("held addresses %v", h.Addrs)
	}
	got := liveaddr.StaleLiterals(e, h)
	for _, s := range []string{"2001:db8:5::77", "203.0.113.50", "2001:db8:5::/64"} {
		if !warned(got, s) {
			t.Errorf("%s: no W-ADDR-1 in %v", s, got)
		}
	}
	for _, s := range []string{"2001:db8:6::77", "2001:db8:5:1::77", "203.0.113.51", "2001:db8:77:1::5", "198.51.100.0/24", "2001:db8:5::/48"} {
		if warned(got, s) {
			t.Errorf("%s: warned, and it holds no address that moves", s)
		}
	}
	// A PPP session's address, from outside the layer.
	e2 := eff(t, []rowSpec{entry("a", "198.51.100.9"), entry("a", "198.51.100.10")}, schema.Layer{})
	got = liveaddr.StaleLiterals(e2, liveaddr.HeldNow(e2, map[netip.Addr]string{netip.MustParseAddr("198.51.100.9"): "ppp0"}))
	if !warned(got, "198.51.100.9") || warned(got, "198.51.100.10") {
		t.Errorf("a session's address: %v", got)
	}
	// Nothing held, nothing to say (the control for a box with no delegation).
	if got := liveaddr.StaleLiterals(e2, liveaddr.Held{}); len(got) != 0 {
		t.Errorf("with nothing held: %v", got)
	}
}

func mustVal(t *testing.T, s string) schema.Value {
	t.Helper()
	v, err := schema.String(64).Normalize(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
