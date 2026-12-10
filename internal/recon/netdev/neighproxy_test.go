package netdev

import "testing"

// A row that isn't published is not satisfied by a proxy entry left in the kernel, whatever else is
// there (the ordinary entry may be too); a published row is satisfied by one. Both read from the rule.
func TestNeighOKProxyEntry(t *testing.T) {
	plain := NeighInfo{Addr: "192.0.2.5", Iface: "x0", MAC: "02:00:00:00:00:05", State: nudPermanent}
	both := plain
	both.Proxy = true
	unpub := &NeighSpec{Addr: "192.0.2.5", Iface: "x0", MAC: "02:00:00:00:00:05", State: "permanent"}
	pub := &NeighSpec{Addr: "192.0.2.5", Iface: "x0", Published: true}
	if !neighOK(unpub, plain) {
		t.Error("the control: an unpublished row with its ordinary entry should be satisfied")
	}
	if neighOK(unpub, both) {
		t.Error("an unpublished row with a proxy entry still there should not be satisfied")
	}
	if neighOK(unpub, NeighInfo{Addr: "192.0.2.5", Iface: "x0", Proxy: true}) {
		t.Error("an unpublished row with only a proxy entry should not be satisfied")
	}
	if !neighOK(pub, both) || neighOK(pub, plain) {
		t.Error("a published row is satisfied by a proxy entry and not by an ordinary one")
	}
}
