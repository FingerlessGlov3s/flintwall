package commit

import (
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// A-5220, A-5276: a managed record written before IPv4 and IPv6 had tables of their own is read on its family's
// table: a published IPv6 address or neighbour on /ip/address or /ip/neighbor (an addon's tunnel address) goes to
// /ipv6/address or /ipv6/neighbor, and a record on /routing/route to /ip/route or /ipv6/route by its destination,
// else by an address it sets. The controls: an IPv4 address stays where it is, and a route record that says no
// family goes to IPv4's table.
func TestManagedRecordsOfBeforeTheSplitAreReadOnTheirFamilysTable(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	raw := func(m map[string]string) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		for k, v := range m {
			out[k], _ = json.Marshal(v)
		}
		return out
	}
	cases := []struct {
		path   string
		fields map[string]string
		want   string
	}{
		{"/ip/address", map[string]string{"address": "2001:db8:7::7/128", "interface": "vpn0"}, "/ipv6/address"},
		{"/ip/address", map[string]string{"address": "198.51.100.7/32", "interface": "vpn0"}, "/ip/address"},
		{"/ip/neighbor", map[string]string{"address": "2001:db8::9", "interface": "eth1"}, "/ipv6/neighbor"},
		{"/ip/neighbor", map[string]string{"address": "192.0.2.9", "interface": "eth1"}, "/ip/neighbor"},
		{"/routing/route", map[string]string{"dst-address": "2001:db8:100::/48", "gateway": "eth1"}, "/ipv6/route"},
		{"/routing/route", map[string]string{"dst-address": "198.51.100.0/24", "gateway": "2001:db8::1"}, "/ip/route"},
		{"/routing/route", map[string]string{"pref-src": "2001:db8::5"}, "/ipv6/route"},
		{"/routing/route", map[string]string{"pref-src": "192.0.2.5"}, "/ip/route"},
		{"/routing/route", map[string]string{"comment": "x"}, "/ip/route"},
	}
	for _, c := range cases {
		if got := movedRecordPath(reg, c.path, raw(c.fields)); got != c.want {
			t.Errorf("%s %v: read on %s, want %s", c.path, c.fields, got, c.want)
		}
	}
	// Through the decoder: a published IPv6 address on /ip/address is read, not set aside as unreadable.
	f := managedFile{Format: store.ManagedFormat, Records: []managedRecordFile{
		{Path: "/ip/address", ID: "A1", Owner: "addon:vpn-manager", Published: true, Fields: raw(map[string]string{"address": "2001:db8:7::7/128", "interface": "vpn0"})},
		{Path: "/ip/address", ID: "A2", Owner: "addon:vpn-manager", Published: true, Fields: raw(map[string]string{"address": "198.51.100.7/32", "interface": "vpn0"})},
	}}
	recs, unknown, bad, err := decodeManagedRecords(reg, f)
	if err != nil || len(unknown) != 0 || len(bad) != 0 || len(recs) != 2 {
		t.Fatalf("decoded %d, unknown %v, unreadable %v, err %v", len(recs), unknown, bad, err)
	}
	got := map[string]string{}
	for _, r := range recs {
		got[r.ID] = r.Path
	}
	if got["A1"] != "/ipv6/address" || got["A2"] != "/ip/address" {
		t.Fatalf("paths: %v", got)
	}
}
