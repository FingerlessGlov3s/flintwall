package traffic

import (
	"net/netip"
	"strings"
	"testing"
)

// An IPv4-mapped prefix shorter than /96 is refused, where it once parsed to an invalid prefix
// that matched nothing (and everything when negated). Controls: /96 and longer map to the IPv4 prefix,
// and a plain IPv6 prefix of the same length is kept as IPv6.
func TestMappedPrefixShorterThan96IsRefused(t *testing.T) {
	for _, s := range []string{"::ffff:0:0/80", "!::ffff:0:0/80", "::ffff:0:0/95", "::ffff:192.0.2.0/64"} {
		if f, err := ParseAddrFilter(s); err == nil || !strings.Contains(err.Error(), "shorter than /96") {
			t.Errorf("%s: parsed to %+v, error %v", s, f, err)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"::ffff:192.0.2.0/120", "192.0.2.0/24"},
		{"::ffff:0:0/96", "0.0.0.0/0"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"2001:db8::/80", "2001:db8::/80"},
		{"::/0", "::/0"},
	} {
		f, err := ParseAddrFilter(c.in)
		if err != nil || f.Prefix != netip.MustParsePrefix(c.want) || !f.Prefix.IsValid() {
			t.Errorf("%s: %+v, %v, want %s", c.in, f, err, c.want)
		}
	}
}
