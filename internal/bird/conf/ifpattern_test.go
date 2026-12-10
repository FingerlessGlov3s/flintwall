package conf

import (
	"net/netip"
	"path"
	"strings"
	"testing"
)

// birdMatch is an independent model of BIRD's iface_patt_match (nest/iface.c): the nodes are tried in
// order, the first whose pattern (when it has one) and prefix (when it has one) both match decides,
// and a pattern with a leading - decides "no". A node with a prefix and no pattern takes any
// interface. The nodes are read back from the text the generator wrote.
func birdMatch(t *testing.T, list, name string, addrs ...string) bool {
	t.Helper()
	for _, node := range strings.Split(list, ", ") {
		pat, pfx := "", ""
		if strings.HasPrefix(node, `"`) {
			i := strings.Index(node[1:], `"`) + 1
			pat, pfx = node[1:i], strings.TrimSpace(node[i+1:])
		} else {
			pfx = node
		}
		neg := strings.HasPrefix(pat, "-")
		pat = strings.TrimPrefix(pat, "-")
		if pat != "" {
			if ok, _ := path.Match(pat, name); !ok {
				continue
			}
		}
		if pfx != "" {
			p := netip.MustParsePrefix(pfx)
			hit := false
			for _, a := range addrs {
				hit = hit || p.Contains(netip.MustParseAddr(a))
			}
			if !hit {
				continue
			}
		}
		return !neg
	}
	return false
}

// An exclusion works whatever order it was written in, and a network binds to every
// pattern, not only the last. The controls are the interfaces that should run OSPF.
func TestInterfacePatternsAreFirstMatch(t *testing.T) {
	g := &gen{}
	cases := []struct {
		pats, nets []string
		name       string
		addrs      []string
		want       bool
	}{
		// An exclusion after a wildcard, which BIRD would never reach (IPv4).
		{[]string{"*", "-wan0"}, nil, "wan0", nil, false},
		{[]string{"*", "-wan0"}, nil, "lan0", nil, true},
		{[]string{"lan*", "-lan9"}, nil, "lan9", nil, false},
		{[]string{"lan*", "-lan9"}, nil, "lan1", nil, true},
		// Networks bind to each pattern (IPv4).
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "gre9", []string{"192.0.2.5"}, false},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "eth1", []string{"192.0.2.5"}, true},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "eth1", []string{"198.51.100.1"}, false},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "gre1", []string{"192.0.2.9"}, true},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "gre1", []string{"203.0.113.1"}, false},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"192.0.2.0/26"}, "lo0", []string{"192.0.2.7"}, false},
		{[]string{"eth1", "gre*"}, []string{"192.0.2.0/26", "198.51.100.0/24"}, "eth1", []string{"198.51.100.9"}, true},
		// The same with IPv6 addresses.
		{[]string{"eth1", "gre*", "-gre9"}, []string{"2001:db8::/64"}, "gre9", []string{"2001:db8::5"}, false},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"2001:db8::/64"}, "eth1", []string{"2001:db8::5"}, true},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"2001:db8::/64"}, "eth1", []string{"2001:db8:1::5"}, false},
		{[]string{"eth1", "gre*", "-gre9"}, []string{"2001:db8::/64"}, "lo0", []string{"2001:db8::7"}, false},
	}
	for _, c := range cases {
		list := g.ifacePatterns(c.pats, c.nets)
		if got := birdMatch(t, list, c.name, c.addrs...); got != c.want {
			t.Errorf("%v %v: %s %v = %v, want %v (%s)", c.pats, c.nets, c.name, c.addrs, got, c.want, list)
		}
	}
	if len(g.out.Errors) != 0 {
		t.Error(g.out.Errors)
	}
}
