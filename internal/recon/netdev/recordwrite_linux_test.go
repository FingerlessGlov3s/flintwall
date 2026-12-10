//go:build linux

package netdev

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

func TestAddrsToOwnMirrorsWhatApplySends(t *testing.T) {
	links := map[string]LinkInfo{
		"eth0": {Index: 2, MTU: 1500, MAC: "02:00:00:00:00:01"},
		"eth1": {Index: 3, MTU: 1200}, // no IPv6 below 1280
	}
	op := func(do string, s AddrSpec) recon.Op { return recon.Op{Data: addrAction{Do: do, Spec: s}} }
	ops := []recon.Op{
		op("ensure", AddrSpec{Addr: "192.0.2.1/24", Iface: "eth0", Preferred: -1, Valid: -1}),
		op("ensure", AddrSpec{Addr: "2001:db8::1/64", Iface: "eth0", Preferred: -1, Valid: -1}),
		op("add", AddrSpec{Addr: "2001:db8:1::1/64", Iface: "eth1"}),   // IPv6 on a link under 1280: nothing sent
		op("add", AddrSpec{Addr: "198.51.100.1/24", Iface: "eth1"}),    // IPv4 there is fine
		op("ensure", AddrSpec{Addr: "203.0.113.1/24", Iface: "gone0"}), // no such interface yet
		op("remove", AddrSpec{Addr: "192.0.2.77/24", Iface: "eth0"}),   // not an add
		op("forget", AddrSpec{Addr: "192.0.2.78/24", Iface: "eth0"}),
	}
	got := addrsToOwn(ops, links, baseTime, "b1", 0)
	want := []string{"192.0.2.1/24 on eth0", "2001:db8::1/64 on eth0", "198.51.100.1/24 on eth1"}
	if len(got) != len(want) {
		t.Fatalf("owned %v, want %v", got, want)
	}
	for _, k := range want {
		if o, ok := got[k]; !ok || o.Boot != "b1" || !o.At.Equal(baseTime) {
			t.Errorf("%s: %+v, %t", k, o, ok)
		}
	}
	for _, k := range []string{"2001:db8:1::1/64 on eth1", "203.0.113.1/24 on gone0", "192.0.2.77/24 on eth0"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s is on the list, and nothing is sent for it", k)
		}
	}
	// An EUI-64 address is owned under the name it will have.
	eui := AddrSpec{Addr: "2001:db8:2::/64", Iface: "eth0", EUI64: true}
	full, ok := eui64(eui.Addr, "02:00:00:00:00:01")
	if !ok {
		t.Fatal("no EUI-64 address made")
	}
	got = addrsToOwn([]recon.Op{op("ensure", eui)}, links, baseTime, "b1", 0)
	if _, ok := got[fmt.Sprintf("%s on eth0", full)]; !ok {
		t.Errorf("EUI-64: %v, want key for %s", got, full)
	}
}
