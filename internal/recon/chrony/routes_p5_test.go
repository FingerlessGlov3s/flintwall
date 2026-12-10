package chrony

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// What Verify compares to decide on onoffline is the route to each source, asked for the
// sources' own addresses, not the kernel's tables. Both families, a name (probed), and a comment.
func TestRoutesAreAskedPerSource(t *testing.T) {
	const sources = "# time6.example.net: no ipv6 address, so no source\n" +
		"server 192.0.2.7 iburst\n" +
		"server 2001:db8::7 iburst\n" +
		"pool 192.0.2.7 maxsources 2\n" + // the same address twice is asked once
		"server ::ffff:198.51.100.1 iburst\n" + // mapped is the IPv4 address
		"server time.example.net iburst\n"
	addrs, name := sourceAddrs(sources)
	want := []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::7")}
	if !slices.Equal(addrs, want) || !name {
		t.Fatalf("addresses %v, name %v", addrs, name)
	}
	// Control: no name, no probe.
	if a, n := sourceAddrs("server 192.0.2.7 iburst\n"); len(a) != 1 || n {
		t.Errorf("one literal: %v %v", a, n)
	}

	var asked [][]netip.Addr
	var probes []bool
	table := "default via 192.0.2.254"
	s := New(Options{Dir: t.TempDir()})
	s.routeSig = func(a []netip.Addr, p bool) string {
		asked = append(asked, a)
		probes = append(probes, p)
		return table + "|" + strings.Join(strings.Fields(strings.Trim(strings.Repeat("x ", len(a)), " ")), "")
	}
	first := s.routesNow(context.Background(), sources)
	if len(asked) != 1 || !slices.Equal(asked[0], want) || !probes[0] {
		t.Fatalf("asked %v probes %v", asked, probes)
	}
	// The same routes: the same answer, so no onoffline. A moved route: another, so onoffline.
	if again := s.routesNow(context.Background(), sources); again != first {
		t.Errorf("the same routes read differently: %q %q", first, again)
	}
	table = "default via 192.0.2.253"
	if moved := s.routesNow(context.Background(), sources); moved == first {
		t.Errorf("a moved route was not seen")
	}
}
