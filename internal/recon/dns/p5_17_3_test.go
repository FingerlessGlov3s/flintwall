package dns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// A zone's access entry, and outgoing-address by interface name, use the prefix a pool gave
// the LAN, not the row's host part. IPv4 (static) is the control, and the entry is allowed in both
// families.
func TestZoneAccessUsesTheDelegatedPrefix(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	rows := map[string][]map[string]any{
		dnss.Path:        {{"servers": []string{"192.0.2.53"}, "outgoing-address": []string{"lan0"}}},
		dnss.AccessPath:  {{"src-type": "zone", "zone": "lan", "action": "allow"}},
		"/firewall/zone": {{"name": "lan", "interfaces": []string{"lan0"}}},
		"/ip/address":    {{"address": "192.0.2.1/24", "interface": "lan0"}},
		"/ipv6/address":  {{"address": "::1/64", "interface": "lan0", "from-pool": "isp"}},
	}
	e := effOf(t, rows)
	var poolKey schema.RowKey
	for _, r := range e.Rows("/ipv6/address") {
		if r.Get("from-pool").Str() != "" {
			poolKey = schema.RowKey{Path: "/ipv6/address", ID: r.ID}
		}
	}
	access := func(text string) []string {
		var out []string
		for _, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "access-control:") || strings.HasPrefix(strings.TrimSpace(l), "outgoing-interface:") {
				out = append(out, strings.TrimSpace(l))
			}
		}
		return out
	}
	// Before the delegation arrives the placeholder is not a prefix, and not an address to send from.
	got := access(Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Eff: e}).Text)
	for _, bad := range []string{"access-control: ::/64 allow", "outgoing-interface: ::1"} {
		if slices.Contains(got, bad) {
			t.Errorf("the placeholder was written: %q in %v", bad, got)
		}
	}
	for _, want := range []string{"access-control: 192.0.2.0/24 allow", "outgoing-interface: 192.0.2.1"} { // the control
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	// The delegation arrives: the dynamic layer holds the real address.
	v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize("2001:db8:5:1::1/64")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{poolKey: {"address": {Value: v, Owner: "pool"}}}}
	got = access(Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Eff: e}).Text)
	for _, want := range []string{"access-control: 2001:db8:5:1::/64 allow", "access-control: 192.0.2.0/24 allow", "outgoing-interface: 2001:db8:5:1::1"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if sp := dnss.ZonePrefixesEff(e, "lan"); !slices.Equal(sp, []string{"192.0.2.0/24", "2001:db8:5:1::/64"}) {
		t.Errorf("zone prefixes: %v", sp)
	}
	// Without the effective config the pool row is left out rather than written as ::/64.
	if sp := dnss.ZonePrefixes(e.Config, "lan"); !slices.Equal(sp, []string{"192.0.2.0/24"}) {
		t.Errorf("config-only prefixes: %v", sp)
	}
}
