package relay

import (
	"net/netip"
	"testing"
)

// The upstream socket of a DHCPv6 relay is never bound to a link-local source: the bind
// has no scope. The controls are a global and a unique-local source, which are bound.
func TestUpSource6(t *testing.T) {
	srv := []netip.Addr{netip.MustParseAddr("2001:db8:9::1")}
	for _, c := range []struct{ src, want string }{
		{"2001:db8:1::1", "2001:db8:1::1"}, // control: global
		{"fd00:1::1", "fd00:1::1"},         // control: unique local
		{"fe80::1", "::"},                  // the global address is tentative: the kernel picked link-local
		{"", "::"},                         // no route yet
	} {
		got := upSource6(srv, func(netip.Addr) netip.Addr {
			a, _ := netip.ParseAddr(c.src)
			return a
		})
		if got.String() != c.want {
			t.Errorf("source %q: bound %s, want %s", c.src, got, c.want)
		}
	}
	for _, s := range []string{"ff02::1:2", "fe80::9"} {
		got := upSource6([]netip.Addr{netip.MustParseAddr(s)}, func(netip.Addr) netip.Addr { t.Error("asked for a route"); return netip.Addr{} })
		if !got.IsUnspecified() {
			t.Errorf("server %s: %s", s, got)
		}
	}
	if !upSource6(nil, nil).IsUnspecified() {
		t.Error("no server")
	}
}
