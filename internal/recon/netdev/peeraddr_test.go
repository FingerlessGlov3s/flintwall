package netdev

import (
	"net/netip"
	"testing"
)

// An address with a peer is held by the kernel at full length, so a row written with a
// shorter prefix must be found under that key, and its extras read under the same key.
func TestPeerAddressIsKeyedAtFullLength(t *testing.T) {
	for _, c := range []struct{ addr, key string }{
		{"192.0.2.1/24", "192.0.2.1/32 on e1"},
		{"192.0.2.1/32", "192.0.2.1/32 on e1"},
		{"2001:db8::1/64", "2001:db8::1/128 on e1"},
		{"2001:db8::1/128", "2001:db8::1/128 on e1"},
	} {
		peer := "192.0.2.2"
		if netip.MustParsePrefix(c.addr).Addr().Is6() {
			peer = "2001:db8::2"
		}
		x := AddrSpec{Addr: c.addr, Iface: "e1", Peer: peer}
		if got := x.Key(); got != c.key {
			t.Errorf("%s with a peer: key %q, want %q", c.addr, got, c.key)
		}
		// Control: with no peer the row's own text is the key.
		y := AddrSpec{Addr: c.addr, Iface: "e1"}
		if got := y.Key(); got != c.addr+" on e1" {
			t.Errorf("%s with no peer: key %q", c.addr, got)
		}
	}
	// The plan finds the address the kernel holds at full length: no add, no removed-externally.
	a := &Addresses{}
	d := AddrsDesired{Addrs: []AddrSpec{{Addr: "192.0.2.1/24", Iface: "e1", Peer: "192.0.2.2", PeerLen: 32, Preferred: -1, Valid: -1}}}
	act := &AddrsActual{
		Addrs:  map[string]AddrInfo{"192.0.2.1/32 on e1": {Addr: "192.0.2.1/32", Iface: "e1", Peer: "192.0.2.2", PeerLen: 32}},
		Ifaces: map[string]IfState{"e1": {MTU: 1500}},
		Owned:  map[string]OwnedAddr{"192.0.2.1/32 on e1": {Preferred: -1, Valid: -1}},
	}
	if ops := a.Plan(d, act); len(ops) != 0 {
		t.Errorf("the address is there at /32: %+v", ops)
	}
	// Control: with the kernel holding nothing, the plan adds it.
	act.Addrs = map[string]AddrInfo{}
	if ops := a.Plan(d, act); len(ops) != 1 {
		t.Errorf("control: an absent address plans %+v", ops)
	}
}

func TestExtrasAreKeyedLikeTheAddress(t *testing.T) {
	ip := netip.MustParseAddr
	for _, c := range []struct {
		name        string
		local, addr string
		plen, want  int
	}{
		{"plain v4", "192.0.2.1", "192.0.2.1", 24, 24},
		{"v4 with a peer", "192.0.2.1", "192.0.2.2", 30, 32},
		{"plain v6", "", "2001:db8::1", 64, 64},
		{"v6 with a peer", "2001:db8::1", "2001:db8::2", 126, 128},
	} {
		var l, a netip.Addr
		if c.local != "" {
			l = ip(c.local)
		}
		a = ip(c.addr)
		if got := extraPrefixLen(l, a, c.plen); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
