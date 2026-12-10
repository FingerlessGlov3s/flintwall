package chrony

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A zone numbered from a pool is allowed by the prefix the pool gave it, not by the row's host
// part. Before the piece arrives no IPv6 line is written for it; a disabled row is not allowed either.
// The IPv4 row and the fixed IPv6 row on another interface are the controls.
func TestAllowedZoneUsesThePoolsPiece(t *testing.T) {
	zone := row{path: "/firewall/zone", id: "01J00000000000000000000Z01", fields: map[string]any{"name": "LAN", "interfaces": []string{"lan", "dmz"}}}
	rows := []row{
		{path: "/ip/address", id: "01J00000000000000000000A01", fields: map[string]any{"address": "192.0.2.1/24", "interface": "lan"}},
		{path: "/ipv6/address", id: "01J00000000000000000000A02", fields: map[string]any{"address": "::1/64", "interface": "lan", "from-pool": "isp"}},
		{path: "/ipv6/address", id: "01J00000000000000000000A03", fields: map[string]any{"address": "2001:db8:77::1/64", "interface": "dmz"}},
		{path: "/ip/address", id: "01J00000000000000000000A04", fields: map[string]any{"address": "198.51.100.1/24", "interface": "dmz", "disabled": true}},
		zone,
		{path: "/system/ntp/server", fields: map[string]any{"disabled": false, "allowed-zones": []string{"01J00000000000000000000Z01"}}},
	}
	e := effective(t, rows...)
	allow := func() []string {
		st, err := New(Options{Dir: "/var/lib/flintwall/ntp"}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return st.(State).Allow
	}
	if got := allow(); !slices.Equal(got, []string{"192.0.2.0/24", "2001:db8:77::/64"}) {
		t.Errorf("before the piece: %v", got)
	}
	key := schema.RowKey{Path: "/ipv6/address", ID: "01J00000000000000000000A02"}
	v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize("2001:db8:5:1::1/64")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{key: {"address": {Value: v, Owner: "pool"}}}}
	if got := allow(); !slices.Equal(got, []string{"192.0.2.0/24", "2001:db8:5:1::/64", "2001:db8:77::/64"}) {
		t.Errorf("with the piece: %v", got)
	}
}
