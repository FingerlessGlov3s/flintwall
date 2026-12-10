package dns

import (
	"slices"
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// With a NAT64 prefix, each IPv4 range rebinding protection strips is stripped under the
// prefix too, since an address there is a way to that IPv4 host. The controls: a public IPv4 address
// under the prefix is not stripped, the setting off or no dns64-prefix writes none of them, and the
// IPv4 and IPv6 entries stay.
func TestRebindStripsTheNAT64Mapping(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	render := func(f map[string]any) []string {
		f["servers"] = []string{"192.0.2.53"}
		return rebindLines(Render(cfg(t, map[string][]map[string]any{dnss.Path: {f}}), Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{}).Text)
	}
	on := render(map[string]any{"dns64-prefix": "64:ff9b::/96", "rebind-protection": true, "rebind-extra-prefixes": []string{"203.0.113.0/24"}})
	for _, want := range []string{
		"private-address: 10.0.0.0/8", "private-address: fc00::/7",
		"private-address: 64:ff9b::a00:0/104",     // 10.0.0.0/8
		"private-address: 64:ff9b::c0a8:0/112",    // 192.168.0.0/16, the finding's example (c0a8:101)
		"private-address: 64:ff9b::7f00:0/104",    // loopback
		"private-address: 64:ff9b::cb00:7100/120", // an extra prefix
	} {
		if !slices.Contains(on, want) {
			t.Errorf("missing %q in %v", want, on)
		}
	}
	for _, not := range []string{"private-address: 64:ff9b::/96", "private-address: 64:ff9b::808:808/128", "private-address: 64:ff9b::808:0/112"} {
		if slices.Contains(on, not) {
			t.Errorf("a public address under the prefix is stripped: %q", not)
		}
	}
	for _, f := range []map[string]any{
		{"rebind-protection": true}, // no NAT64 prefix
		{"dns64-prefix": "64:ff9b::/96", "rebind-protection": false},
	} {
		for _, l := range render(f) {
			if len(l) > 20 && l[:20] == "private-address: 64:" {
				t.Errorf("%v wrote %q", f, l)
			}
		}
	}
	if m, ok := nat64Mapped("2001:db8:64::/96", "192.168.1.0/24"); !ok || m != "2001:db8:64::c0a8:100/120" {
		t.Errorf("another prefix: %q %v", m, ok)
	}
	if _, ok := nat64Mapped("64:ff9b::/96", "fc00::/7"); ok {
		t.Error("an IPv6 prefix was mapped")
	}
}
