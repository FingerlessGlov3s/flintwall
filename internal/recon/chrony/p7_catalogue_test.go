package chrony

import (
	"slices"
	"testing"
)

// allowed-networks serves the prefix of each named DHCP network, and no other: the network no entry
// names is the control. The IPv6 allowed-prefix beside it shows the list holds both families (the
// DHCP server has no IPv6 network rows, so an IPv6 client network is named by prefix or zone).
func TestAllowedNetworksAreServed(t *testing.T) {
	rows := []row{
		{path: "/ip/dhcp-server/network", id: "01J00000000000000000000N01", fields: map[string]any{"address": "192.0.2.0/24"}},
		{path: "/ip/dhcp-server/network", id: "01J00000000000000000000N02", fields: map[string]any{"address": "198.51.100.0/24"}},
		{path: "/system/ntp/server", fields: map[string]any{"disabled": false, "allowed-networks": []string{"01J00000000000000000000N01"}, "allowed-prefixes": []string{"2001:db8:7::/48"}}},
	}
	st, err := New(Options{Dir: "/var/lib/flintwall/ntp"}).Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.(State).Allow; !slices.Equal(got, []string{"192.0.2.0/24", "2001:db8:7::/48"}) {
		t.Errorf("allow = %v", got)
	}
	// Taking the entry away takes the prefix away.
	rows[2].fields["allowed-networks"] = []string{}
	st, _ = New(Options{Dir: "/var/lib/flintwall/ntp"}).Desired(effective(t, rows...))
	if got := st.(State).Allow; !slices.Equal(got, []string{"2001:db8:7::/48"}) {
		t.Errorf("allow with no network = %v", got)
	}
}
