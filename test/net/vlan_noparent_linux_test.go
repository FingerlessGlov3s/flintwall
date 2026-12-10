package nettest

import (
	"strings"
	"testing"
)

// TestVLANNeedsItsParentsRow: a VLAN over a port that has no /interface/ethernet row is refused at the
// commit, with a code that names the port and what to add, where it used to fail at apply with only
// "network is down". The control is the same VLAN with the port's row, which applies and carries an
// address of each family (read from the kernel), for both an 802.1Q and an 802.1ad VLAN.
func TestVLANNeedsItsParentsRow(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	for _, proto := range []string{"802.1Q", "802.1ad"} {
		x := b.Begin()
		x.Add("/interface/vlan", obj{"name": "v5", "vlan-id": 5, "protocol": proto, "parent": "p0"})
		r := x.commitAcked()
		if r.Status != "rejected" || !strings.Contains(r.raw, "E-VLAN-NOROW") || !strings.Contains(r.raw, "p0") {
			t.Fatalf("%s over a port with no row: %s", proto, r.raw)
		}
		if b.NS.Has("v5") {
			t.Errorf("%s: a VLAN was made over a port with no row", proto)
		}
	}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	for i, proto := range []string{"802.1Q", "802.1ad"} {
		name := []string{"v5", "v6"}[i]
		x.Add("/interface/vlan", obj{"name": name, "vlan-id": 5 + i, "protocol": proto, "parent": "p0"})
		x.Add("/ip/address", obj{"address": []string{"192.0.2.1/24", "198.51.100.1/24"}[i], "interface": name})
		x.Add("/ipv6/address", obj{"address": []string{"2001:db8:5::1/64", "2001:db8:6::1/64"}[i], "interface": name, "no-dad": true})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("control, the same VLANs with the port's row: %s", r.raw)
	}
	for i, name := range []string{"v5", "v6"} {
		a4, a6 := []string{"192.0.2.1/24", "198.51.100.1/24"}[i], []string{"2001:db8:5::1/64", "2001:db8:6::1/64"}[i]
		if !b.NS.Has(name) || !contains(b.NS.Addrs(name), a4) || !contains(b.NS.Addrs(name), a6) {
			t.Errorf("%s is missing or has no address of each family: %v", name, b.NS.Addrs(name))
		}
	}
}
