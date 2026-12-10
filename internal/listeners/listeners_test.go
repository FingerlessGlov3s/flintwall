package listeners

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// msg builds a struct inet_diag_msg the way the kernel writes it, with an optional IPV6_V6ONLY attribute.
func msg(family, state byte, src string, sport, dport uint16, v6only *byte) []byte {
	b := make([]byte, diagMsgLen)
	b[0], b[1] = family, state
	binary.BigEndian.PutUint16(b[4:], sport)
	binary.BigEndian.PutUint16(b[6:], dport)
	a := netip.MustParseAddr(src)
	if a.Is4() {
		a4 := a.As4()
		copy(b[8:], a4[:])
	} else {
		a16 := a.As16()
		copy(b[8:], a16[:])
	}
	binary.LittleEndian.PutUint32(b[64:], 1000)
	binary.LittleEndian.PutUint32(b[68:], 4242)
	if v6only != nil {
		// an unrelated attribute first, so the walk has to step over it
		b = append(b, 8, 0, 5, 0, 1, 2, 3, 4)
		b = append(b, 5, 0, skV6OnlyAttr, 0, *v6only, 0, 0, 0)
	}
	return b
}

func TestParseDiag(t *testing.T) {
	one, zero := byte(1), byte(0)
	tests := []struct {
		name  string
		proto string
		data  []byte
		want  string
		dual  bool
		ok    bool
	}{
		{"v4 listener", "tcp", msg(2, tcpListen, "192.0.2.1", 22, 0, nil), "tcp 192.0.2.1:22", false, true},
		{"v4 wildcard", "tcp", msg(2, tcpListen, "0.0.0.0", 80, 0, nil), "tcp 0.0.0.0:80", false, true},
		{"v6 wildcard is dual", "tcp", msg(10, tcpListen, "::", 80, 0, &zero), "tcp [::]:80", true, true},
		{"v6 wildcard, v6only", "tcp", msg(10, tcpListen, "::", 80, 0, &one), "tcp [::]:80", false, true},
		{"v6 address", "tcp", msg(10, tcpListen, "2001:db8::10", 443, 0, &zero), "tcp [2001:db8::10]:443", false, true},
		{"v4 address through an IPv6 socket", "tcp", msg(10, tcpListen, "::ffff:192.0.2.9", 443, 0, &zero), "tcp 192.0.2.9:443", false, true},
		{"udp bound", "udp", msg(2, tcpClose, "0.0.0.0", 68, 0, nil), "udp 0.0.0.0:68", false, true},
		{"udp connected is not listening", "udp", msg(2, 1, "192.0.2.1", 5000, 53, nil), "", false, false},
		{"udp with a peer in CLOSE is not listening", "udp", msg(2, tcpClose, "192.0.2.1", 5000, 53, nil), "", false, false},
		{"tcp established is not listening", "tcp", msg(2, 1, "192.0.2.1", 22, 0, nil), "", false, false},
		{"short message", "tcp", make([]byte, 10), "", false, false},
	}
	for _, tc := range tests {
		s, ok := ParseDiag(tc.proto, tc.data)
		if ok != tc.ok || (ok && (s.ID() != tc.want || s.Dual != tc.dual)) {
			t.Errorf("%s: got %q dual %v ok %v, want %q dual %v ok %v", tc.name, s.ID(), s.Dual, ok, tc.want, tc.dual, tc.ok)
		}
		if ok && (s.UID != 1000 || s.Inode != 4242) {
			t.Errorf("%s: uid %d inode %d", tc.name, s.UID, s.Inode)
		}
	}
	if s, _ := ParseDiag("tcp", msg(10, tcpListen, "::", 80, 0, &zero)); s.Family() != "both" {
		t.Errorf("family %s", s.Family())
	}
}
