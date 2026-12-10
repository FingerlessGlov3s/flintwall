package ppp

import (
	"strings"
	"testing"
)

// The default MTU follows the family: at commit for an address, at the attempt for a name. An
// explicit number always wins, and IPv4 stays at 1450 (A-730).
func TestL2TPCommitMTU(t *testing.T) {
	for _, c := range []struct {
		to       string
		want     int
		explicit int
	}{
		{"192.0.2.1", 1450, 0},
		{"2001:db8::1", 1430, 0},
		{"::ffff:192.0.2.1", 1450, 0}, // a mapped address is IPv4
		{"2001:db8::1", 1400, 1400},
		{"192.0.2.1", 1400, 1400},
		{"l2tp.example.net", 0, 0}, // a name waits for the attempt
	} {
		s := Spec{L2TP: &L2TPSpec{ConnectTo: c.to}}
		if c.explicit != 0 {
			s.MTU, s.MRU, s.MTUSet, s.MRUSet = c.explicit, c.explicit, true, true
		}
		l2tpCommitMTU(&s)
		if s.MTU != c.want || s.MRU != c.want {
			t.Errorf("%s explicit %d: mtu %d mru %d, want %d", c.to, c.explicit, s.MTU, s.MRU, c.want)
		}
	}
	// PPPoE is untouched.
	if p := (Spec{}); func() bool { l2tpCommitMTU(&p); return p.MTU != 0 }() {
		t.Error("a spec with no L2TP got an MTU")
	}
}

func TestL2TPAuto(t *testing.T) {
	name := Spec{L2TP: &L2TPSpec{ConnectTo: "l2tp.example.net"}}
	explicit := Spec{L2TP: &L2TPSpec{ConnectTo: "l2tp.example.net"}, MTU: 1400, MRU: 1380, MTUSet: true, MRUSet: true}
	for _, c := range []struct {
		name     string
		s        Spec
		resolved string
		mtu, mru int
		note     string
	}{
		{"name to IPv4", name, "192.0.2.7", 1450, 1450, "ipv4 underlay"},
		{"name to IPv6", name, "2001:db8::7", 1430, 1430, "ipv6 underlay"},
		{"name to a mapped IPv4", name, "::ffff:192.0.2.7", 1450, 1450, "ipv4 underlay"},
		{"explicit over IPv6", explicit, "2001:db8::7", 1400, 1380, "explicit"},
		{"explicit over IPv4", explicit, "192.0.2.7", 1400, 1380, "explicit"},
	} {
		mtu, mru, nm, nr := L2TPAuto(&c.s, c.resolved)
		if mtu != c.mtu || mru != c.mru || !strings.Contains(nm, c.note) || !strings.Contains(nr, c.note) {
			t.Errorf("%s: %d %d %q %q, want %d %d %q", c.name, mtu, mru, nm, nr, c.mtu, c.mru, c.note)
		}
	}
	// The two families differ, so a check that ignored the family would pass neither.
	a, _, _, _ := L2TPAuto(&name, "192.0.2.7")
	b, _, _, _ := L2TPAuto(&name, "2001:db8::7")
	if a-b != 20 {
		t.Errorf("IPv6 should take 20 bytes less: %d %d", a, b)
	}
}
