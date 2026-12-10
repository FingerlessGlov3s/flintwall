package sshd

import (
	"net"
	"net/netip"
	"testing"
)

// The prefix length the box CA's constraints are made from: IPv4 with a 4-byte or a 16-byte mask,
// and IPv6. A mask that isn't a prefix gives none.
func TestWithMask(t *testing.T) {
	cases := []struct {
		ip   string
		mask net.IPMask
		want string
		ok   bool
	}{
		{"192.0.2.10", net.CIDRMask(24, 32), "192.0.2.10/24", true},
		{"192.0.2.10", net.CIDRMask(120, 128), "192.0.2.10/24", true},
		{"2001:db8:90::11", net.CIDRMask(64, 128), "2001:db8:90::11/64", true},
		{"2001:db8:90::11", net.CIDRMask(128, 128), "2001:db8:90::11/128", true},
		{"192.0.2.10", net.CIDRMask(8, 128), "", false}, // fewer than the mapped prefix's 96 bits
		{"192.0.2.10", net.IPMask{255, 0, 255, 0}, "", false},
	}
	for _, c := range cases {
		got, ok := withMask(netip.MustParseAddr(c.ip), c.mask)
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("%s %v: %v %v, want %q %v", c.ip, c.mask, got, ok, c.want, c.ok)
		}
	}
}
