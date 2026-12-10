package fw

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

func rng(a, b string) nft.Range {
	return nft.Range{First: netip.MustParseAddr(a), Last: netip.MustParseAddr(b)}
}

// The table's filter box for show-entries (A-4661): an address keeps the entries that hold it, on its own family
// only; other text keeps the entries whose text holds it; nothing keeps all. IPv4 and IPv6, each with a control
// that the entry beside it is left out.
func TestFilterEntries(t *testing.T) {
	all := []nft.Range{rng("192.0.2.0", "192.0.2.255"), rng("198.51.100.7", "198.51.100.7"), rng("2001:db8::", "2001:db8::ffff"), rng("2001:db8:1::1", "2001:db8:1::1")}
	texts := func(l []nft.Range) (out []string) {
		for _, r := range l {
			out = append(out, r.Text())
		}
		return out
	}
	cases := []struct {
		f    string
		want []string
	}{
		{"", texts(all)},
		{"192.0.2.77", []string{"192.0.2.0-192.0.2.255"}},
		{"198.51.100.8", nil},
		{"2001:db8::42", []string{"2001:db8::-2001:db8::ffff"}},
		{"2001:DB8:1::1", []string{"2001:db8:1::1"}},
		{"::ffff:198.51.100.7", []string{"198.51.100.7"}},
		{"198.51", []string{"198.51.100.7"}},
		{"DB8:1", []string{"2001:db8:1::1"}},
	}
	for _, c := range cases {
		if got := texts(filterEntries(all, c.f)); len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("filter %q: %v, want %v", c.f, got, c.want)
		}
	}
}
