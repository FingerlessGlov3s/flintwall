package dns

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// A NAT64 prefix the box knows of, from dns64-prefix or from /ipv6/nd pref64, strips what the
// IPv4 ranges strip, in the main resolver and in a view, at every length RFC 6052 allows.
func TestNAT64MappingAtEveryLength(t *testing.T) {
	// RFC 6052 section 2.4's examples for 192.0.2.33.
	for _, c := range []struct{ nat64, v4, want string }{
		{"2001:db8::/32", "192.0.2.33/32", "2001:db8:c000:221::/64"},
		{"2001:db8:100::/40", "192.0.2.33/32", "2001:db8:1c0:2:21::/80"},
		{"2001:db8:122::/48", "192.0.2.33/32", "2001:db8:122:c000:2:2100::/88"},
		{"2001:db8:122:300::/56", "192.0.2.33/32", "2001:db8:122:3c0:0:221::/96"},
		{"2001:db8:122:344::/64", "192.0.2.33/32", "2001:db8:122:344:c0:2:2100:0/104"},
		{"2001:db8:122:344::/96", "192.0.2.33/32", "2001:db8:122:344::c000:221/128"},
		// A range that stops before the reserved octet, and one that crosses it.
		{"2001:db8::/32", "10.0.0.0/8", "2001:db8:a00::/40"},
		{"2001:db8:122::/48", "10.0.0.0/8", "2001:db8:122:a00::/56"},
		{"2001:db8:122::/48", "192.168.0.0/16", "2001:db8:122:c0a8::/64"},
		{"2001:db8:122::/48", "192.168.1.0/24", "2001:db8:122:c0a8:1::/80"},
	} {
		got, ok := nat64Mapped(c.nat64, c.v4)
		if !ok || netip.MustParsePrefix(got) != netip.MustParsePrefix(c.want) {
			t.Errorf("%s under %s: %q %v, want %s", c.v4, c.nat64, got, ok, c.want)
		}
	}
}

func TestRebindStripsEveryNAT64PrefixTheBoxHas(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	rows := map[string][]map[string]any{
		dnss.Path:        {{"servers": []string{"192.0.2.53"}, "rebind-protection": true}},
		"/firewall/zone": {{"name": "lan", "interfaces": []string{"lan0"}}},
		"/ip/address":    {{"address": "192.0.2.1/24", "interface": "lan0"}},
		"/ipv6/nd":       {{"interface": "lan0", "pref64": "2001:db8:64::/64"}},
		dnss.ViewPath:    {{"name": "v", "zone": "lan", "outgoing-interface": "lan0", "servers": []string{"192.0.2.53"}}},
	}
	e := effOf(t, rows)
	// 10.0.0.0/8 under a /64 prefix is 2001:db8:64:0:a::/80 (the reserved octet, then the address 0x0a).
	has := func(lines []string) bool { return slices.Contains(lines, "private-address: 2001:db8:64:0:a::/80") }
	if got := rebindLines(Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Eff: e}).Text); !has(got) {
		t.Errorf("main resolver with only pref64: %v", got)
	}
	v := renderOne(t, e)
	if got := rebindLines(v.Text); !has(got) {
		t.Errorf("view with only pref64: %v", got)
	}
	// With dns64-prefix set the view strips under it as well.
	rows[dnss.Path][0]["dns64-prefix"] = "64:ff9b::/96"
	e = effOf(t, rows)
	if got := rebindLines(renderOne(t, e).Text); !slices.Contains(got, "private-address: 64:ff9b::a00:0/104") {
		t.Errorf("view with dns64-prefix: %v", got)
	}
	// Controls: no NAT64 prefix anywhere, none written; a disabled nd row's prefix is not used.
	delete(rows, "/ipv6/nd")
	delete(rows[dnss.Path][0], "dns64-prefix")
	e = effOf(t, rows)
	for _, l := range append(rebindLines(renderOne(t, e).Text), rebindLines(Render(e.Config, Paths{Dir: "/run/u", User: "unbound"}, now, Inputs{Eff: e}).Text)...) {
		if len(l) > 20 && (l[:20] == "private-address: 200" || l[:20] == "private-address: 64:") {
			t.Errorf("no NAT64 prefix, and %q is written", l)
		}
	}
	rows["/ipv6/nd"] = []map[string]any{{"interface": "lan0", "pref64": "2001:db8:64::/64", "disabled": true}}
	e = effOf(t, rows)
	if got := rebindLines(renderOne(t, e).Text); has(got) {
		t.Errorf("a disabled row's NAT64 prefix is used: %v", got)
	}
}
