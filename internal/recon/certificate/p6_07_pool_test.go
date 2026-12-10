package certificate

import (
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// The management certificate's addresses are the live ones: a pool's row only once it has its piece.
// The IPv4 row and a disabled row are the controls.
func TestConfigMgmtAddressesWaitForThePoolsPiece(t *testing.T) {
	reg := mustReg(t)
	b := schema.EmptyConfig().Edit()
	b.Put("/firewall/zone", schema.NewRow("01J0000000000000000000Z001", "").
		With("name", mustVal(t, reg, "/firewall/zone", "name", "MGMT")).
		With("interfaces", mustVal(t, reg, "/firewall/zone", "interfaces", []any{"lan0"})).
		With("management", mustVal(t, reg, "/firewall/zone", "management", []any{"web"})))
	put := func(id, addr string, f map[string]any) {
		path := ipfam.AddressPathFor(addr)
		r := schema.NewRow(id, "").With("address", mustVal(t, reg, path, "address", addr)).With("interface", mustVal(t, reg, path, "interface", "lan0"))
		for k, v := range f {
			r = r.With(k, mustVal(t, reg, path, k, v))
		}
		b.Put(path, r)
	}
	put("01J0000000000000000000A001", "192.0.2.1/24", nil)
	put("01J0000000000000000000A002", "::1/64", map[string]any{"from-pool": "isp"})
	put("01J0000000000000000000A003", "198.51.100.1/24", map[string]any{"disabled": true})
	e := &schema.Effective{Registry: reg, Config: b.Done()}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	if got := configMgmtAddresses(e); !slices.Equal(got, want) {
		t.Fatalf("before the piece: %v", got)
	}
	key := schema.RowKey{Path: "/ipv6/address", ID: "01J0000000000000000000A002"}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{key: {"address": {Value: mustVal(t, reg, "/ipv6/address", "address", "2001:db8:5:1::1/64"), Owner: "pool"}}}}
	want = append(want, netip.MustParsePrefix("2001:db8:5:1::1/64"))
	got := configMgmtAddresses(e)
	slices.SortFunc(got, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	if !slices.Equal(got, want) {
		t.Fatalf("with the piece: %v", got)
	}
}
