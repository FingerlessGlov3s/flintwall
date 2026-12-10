package lldp

import (
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The management addresses of an interface are the ones it has now: a pool's row only once it
// has its piece, never a disabled row. A fixed IPv4 and IPv6 row are the controls.
func TestMgmtAddressesAreTheLiveOnes(t *testing.T) {
	e := effective(t,
		row{"/ip/address", "01J00000000000000000000A01", m{"address": "192.0.2.1/24", "interface": "eth0"}},
		row{"/ipv6/address", "01J00000000000000000000A02", m{"address": "::1/64", "interface": "eth0", "from-pool": "isp"}},
		row{"/ipv6/address", "01J00000000000000000000A03", m{"address": "2001:db8:77::1/64", "interface": "eth0"}},
		row{"/ip/address", "01J00000000000000000000A04", m{"address": "198.51.100.9/24", "interface": "eth0", "disabled": true}},
		row{"/system/lldp", "", m{"interface": "eth0", "advertise-mgmt-address": []string{"eth0"}}})
	mgmt := func() []netip.Addr {
		return desired(t, sub("eth0"), e)["eth0"].Mgmt
	}
	a := netip.MustParseAddr
	if got := mgmt(); !slices.Equal(got, []netip.Addr{a("192.0.2.1"), a("2001:db8:77::1")}) {
		t.Errorf("before the piece: %v", got)
	}
	v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize("2001:db8:5:1::1/64")
	if err != nil {
		t.Fatal(err)
	}
	key := schema.RowKey{Path: "/ipv6/address", ID: "01J00000000000000000000A02"}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{key: {"address": {Value: v, Owner: "pool"}}}}
	if got := mgmt(); !slices.Equal(got, []netip.Addr{a("192.0.2.1"), a("2001:db8:5:1::1"), a("2001:db8:77::1")}) {
		t.Errorf("with the piece: %v", got)
	}
}
