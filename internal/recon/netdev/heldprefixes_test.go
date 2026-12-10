package netdev

import (
	"net/netip"
	"testing"
)

// A-2440: the prefixes a delegation is checked against come from every source and table, IPv6 only,
// with the default route and the kernel's own multicast and local routes left out. Each kind left in
// has its opposite beside it.
func TestHeldFromTakesEverySource(t *testing.T) {
	pfx := netip.MustParsePrefix
	routes := []KernelRoute{
		{Table: tableMain, Dst: pfx("2001:db8:1::/64"), Type: "unicast", Proto: protoKernel, Hops: []KernelHop{{Dev: "lan1"}}},
		{Table: tableMain, Dst: pfx("2001:db8:2::/64"), Type: "unicast", Proto: protoRA, Hops: []KernelHop{{Dev: "wan1"}}},
		{Table: tableMain, Dst: pfx("2001:db8:3::/48"), Type: "unicast", Proto: protoPPP, Hops: []KernelHop{{Dev: "ppp0"}}},
		{Table: tableMain, Dst: pfx("2001:db8:4::/48"), Type: "unicast", Proto: protoBird, Hops: []KernelHop{{Gw: netip.MustParseAddr("2001:db8:ff::1"), Dev: "wan0"}}},
		{Table: 100, Dst: pfx("2001:db8:5::/64"), Type: "unicast", Proto: protoStatic, Hops: []KernelHop{{Dev: "lan2"}}},
		{Table: tableMain, Dst: pfx("2001:db8:6::/48"), Type: "unreachable", Proto: protoStatic},
		{Table: tableMain, Dst: pfx("2001:db8:9::/64"), Type: "unicast", Proto: protoKernel, ExpiresLeft: 1799, Hops: []KernelHop{{Dev: "wan2"}}},
		{Table: tableMain, Dst: pfx("::/0"), Type: "unicast", Proto: protoRA, Hops: []KernelHop{{Dev: "wan1"}}},
		{Table: tableMain, Dst: pfx("ff00::/8"), Type: "multicast", Proto: protoKernel, Hops: []KernelHop{{Dev: "lan1"}}},
		{Table: tableMain, Dst: pfx("192.0.2.0/24"), Type: "unicast", Proto: protoKernel, Hops: []KernelHop{{Dev: "wan0"}}},
	}
	addrs := []AddrInfo{
		{Addr: "2001:db8:7::1/64", Iface: "lan3"},
		{Addr: "2001:db8:8::1/64", Iface: "lan4", Flags: ifaDadFailed},
		{Addr: "198.51.100.1/24", Iface: "lan3"},
	}
	got := heldFrom(routes, addrs)
	want := map[string]HeldPrefix{
		"2001:db8:1::/64": {Iface: "lan1", Origin: "connected"},
		"2001:db8:2::/64": {Iface: "wan1", Origin: "slaac"},
		// Lab: the kernel's route for an advertised on-link prefix is proto kernel with an expiry.
		"2001:db8:9::/64": {Iface: "wan2", Origin: "slaac"},
		"2001:db8:3::/48": {Iface: "ppp0", Origin: "ppp"},
		"2001:db8:4::/48": {Iface: "wan0"},
		"2001:db8:5::/64": {Iface: "lan2", Origin: "static, table 100"},
		"2001:db8:6::/48": {Origin: "unreachable static", Unreach: true},
		"2001:db8:7::/64": {Iface: "lan3", Origin: "an address"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d prefixes, want %d: %+v", len(got), len(want), got)
	}
	for _, h := range got {
		w, ok := want[h.Prefix.String()]
		if !ok {
			t.Errorf("unexpected %v", h)
			continue
		}
		if h.Iface != w.Iface || h.Unreach != w.Unreach || (w.Origin != "" && h.Origin != w.Origin) {
			t.Errorf("%v: got iface %q origin %q unreach %v, want %+v", h.Prefix, h.Iface, h.Origin, h.Unreach, w)
		}
	}
}
