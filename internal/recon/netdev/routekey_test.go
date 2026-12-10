package netdev

import (
	"fmt"
	"net/netip"
	"testing"
)

// routeKey is built by hand for speed; it has to read exactly as the format it replaced.
func TestRouteKeyReadsAsItAlwaysDid(t *testing.T) {
	for _, p := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001:db8:1:2::/64"),
		netip.MustParsePrefix("2001:db8::1/128"), netip.MustParsePrefix("::ffff:192.0.2.1/128"),
		netip.MustParsePrefix("fe80::/10"), {},
	} {
		for _, table := range []uint32{0, 254, 255, 256, 4294967295} {
			for _, metric := range []uint32{0, 1, 32, 1024, 4294967295} {
				if got, want := routeKey(table, p, metric), fmt.Sprintf("%s table %d metric %d", p, table, metric); got != want {
					t.Errorf("routeKey(%d, %v, %d) = %q, want %q", table, p, metric, got, want)
				}
			}
		}
	}
}
