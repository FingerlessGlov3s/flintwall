//go:build linux

package netdev

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The neighbour table is dumped once a family, whatever the number of interfaces, and each entry
// goes to the interface its index names.
func TestReadNeighsDumpsOncePerFamily(t *testing.T) {
	links := map[string]LinkInfo{}
	for i := 0; i < 300; i++ {
		links[nIface(i)] = LinkInfo{Index: 10 + i}
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	table := map[bool]map[int][]netlink.Neigh{
		false: {
			unix.AF_INET:  {{LinkIndex: 10, IP: net.ParseIP("192.0.2.1"), HardwareAddr: mac, State: netlink.NUD_REACHABLE}, {LinkIndex: 11, IP: net.ParseIP("192.0.2.1"), HardwareAddr: mac}, {LinkIndex: 999, IP: net.ParseIP("192.0.2.9"), HardwareAddr: mac}},
			unix.AF_INET6: {{LinkIndex: 309, IP: net.ParseIP("2001:db8::1"), HardwareAddr: mac, Flags: netlink.NTF_ROUTER}},
		},
		true: {
			unix.AF_INET: {{LinkIndex: 10, IP: net.ParseIP("192.0.2.1"), State: netlink.NUD_PERMANENT}},
		},
	}
	calls := 0
	old := neighListAll
	t.Cleanup(func() { neighListAll = old })
	neighListAll = func(family int, proxy bool) ([]netlink.Neigh, error) { calls++; return table[proxy][family], nil }

	got, err := readNeighs(links)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 4 {
		t.Fatalf("%d dumps for 300 interfaces, want 4 (two families, plain and proxy)", calls)
	}
	if len(got) != 3 {
		t.Fatalf("%d entries, want 3 (an index no link has is left out): %v", len(got), got)
	}
	if e := got["192.0.2.1 on "+nIface(0)]; !e.Proxy || e.Iface != nIface(0) {
		t.Errorf("a proxy entry should win over the plain one of the same key: %+v", e)
	}
	if e := got["192.0.2.1 on "+nIface(1)]; e.Proxy || e.MAC != mac.String() {
		t.Errorf("the same address on another interface is its own entry, and not a proxy: %+v", e)
	}
	if e := got["2001:db8::1 on "+nIface(299)]; !e.Router || e.MAC != mac.String() {
		t.Errorf("an IPv6 entry is read on its interface with its flags: %+v", e)
	}
}

func nIface(i int) string {
	return "nd" + string(rune('a'+i/26/26%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}
