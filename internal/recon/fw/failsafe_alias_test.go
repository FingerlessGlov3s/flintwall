package fw

import (
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// An alias in allowed-from, or the zone's management-src-alias, is written out, as the failsafe has
// no sets. One with no data lets nothing in, as the management row waits for it.
func TestFailsafeWritesAliasesOut(t *testing.T) {
	data := map[string][2][]nft.Range{
		"admins": {{{First: netip.MustParseAddr("192.0.2.10"), Last: netip.MustParseAddr("192.0.2.10")}},
			{{First: netip.MustParseAddr("2001:db8:10::"), Last: netip.MustParseAddr("2001:db8:10::ffff:ffff:ffff:ffff")}}},
		"ops": {{{First: netip.MustParseAddr("192.0.2.0"), Last: netip.MustParseAddr("192.0.2.127")}}, nil},
	}
	contents := func(n string) (v4, v6 []nft.Range) { return data[n][0], data[n][1] }
	e := failsafeConfig(t, map[string]any{"allowed-from": []any{"admins", "198.51.100.0/24"}}, map[string]any{
		"name": "MGMT", "interfaces": []any{"t0"}, "management": []any{"ssh"}, "management-src-alias": "ops"})
	got := failsafeWays(e, contents)
	want := []string{`iifname { "t0" } meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } ip saddr { 192.0.2.0/25 } tcp dport { 22 } accept`}
	if !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}
