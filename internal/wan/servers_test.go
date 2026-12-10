package wan

import (
	"net/netip"
	"testing"
)

// ServerFault holds a WAN peer's DNS or NTP server to one policy for both families (A-2014). Each
// refusal has an accepted address beside it.
func TestServerFault(t *testing.T) {
	own := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")}
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"203.0.113.53", true}, {"2001:db8:53::53", true}, {"fd00::53", true},
		{"127.0.0.1", false}, {"::1", false}, {"224.0.0.251", false}, {"ff02::fb", false},
		{"169.254.1.1", false}, {"fe80::1", false}, {"0.0.0.0", false}, {"::", false},
		{"255.255.255.255", false}, {"::ffff:192.0.2.9", false},
		{"192.0.2.1", false}, {"2001:db8::1", false},
		{"192.0.2.2", true}, {"2001:db8::2", true},
	} {
		got := ServerFault(netip.MustParseAddr(c.addr), own)
		if (got == "") != c.ok {
			t.Errorf("%s: %q, want ok=%v", c.addr, got, c.ok)
		}
	}
}
