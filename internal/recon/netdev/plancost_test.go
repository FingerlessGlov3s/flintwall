package netdev

import (
	"fmt"
	"runtime"
	"testing"

	"flintwall.org/flintwall/internal/schema/iface"
)

// A plan built an index-to-name map for every link and every member, so its cost grew
// with the square of the interface count. The allocation of one plan must grow in step with the
// count: four times the links, about four times the bytes, not sixteen.
func TestPlanCostGrowsWithTheInterfaceCount(t *testing.T) {
	build := func(n int) (LinksDesired, *LinksActual) {
		d := LinksDesired{Tables: map[string][]VLANEntry{}}
		a := &LinksActual{Links: map[string]LinkInfo{"eth0": {Index: 1, Name: "eth0", Kind: "ethernet", MTU: 1500, Up: true}}, Eth: map[string]EthInfo{},
			Owned: map[string]OwnedLink{}, Tables: map[string][]VLANEntry{}, FDB: map[string][]string{}, Ports: map[string]string{}, Members: map[string]string{}}
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("v%d", i)
			id := fmt.Sprintf("01J%023d", i)
			d.Links = append(d.Links, LinkSpec{ID: id, Path: iface.VLAN.Path, Name: name, Kind: "vlan", Parent: "eth0", Up: true, MTU: 1400})
			a.Links[name] = LinkInfo{Index: 10 + i, Name: name, Kind: "vlan", Parent: "eth0", Up: true, MTU: 1400, Data: map[uint16][]byte{}, Slave: map[uint16][]byte{}}
			a.Owned[id] = OwnedLink{Name: name, Kind: "vlan", Path: iface.VLAN.Path}
			d.Members = append(d.Members, MemberSpec{Iface: name, Master: "br0", Kind: "bridge"})
		}
		return d, a
	}
	bytes := func(n int) uint64 {
		d, a := build(n)
		links := parentsFirst(d.Links)
		var m1, m2 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m1)
		planLinks(&d, links, a)
		verifyLinks(&d, a)
		runtime.ReadMemStats(&m2)
		return m2.TotalAlloc - m1.TotalAlloc
	}
	small, big := bytes(250), bytes(1000)
	t.Logf("250 links: %d bytes, 1000 links: %d bytes", small, big)
	if big > small*8 {
		t.Errorf("four times the links cost %.1f times the bytes", float64(big)/float64(small))
	}
}
