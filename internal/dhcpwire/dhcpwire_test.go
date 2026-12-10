package dhcpwire

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// IPv4UDP refuses an address that isn't IPv4, the zero address an interface with no IPv4 address
// gives among them, where it used to panic (parsers review S-2). The control, two IPv4 addresses,
// is a packet whose header checksum sums to zero.
func TestIPv4UDPRefusesWhatIsntIPv4(t *testing.T) {
	good := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct{ src, dst netip.Addr }{
		{netip.Addr{}, good},
		{good, netip.Addr{}},
		{netip.MustParseAddr("2001:db8::1"), good},
		{netip.MustParseAddr("::ffff:192.0.2.1"), good},
	} {
		if _, err := IPv4UDP(c.src, c.dst, 67, 68, []byte("x")); !errors.Is(err, ErrNotIPv4) {
			t.Errorf("%v to %v: %v", c.src, c.dst, err)
		}
	}
	pkt, err := IPv4UDP(good, netip.MustParseAddr("192.0.2.100"), 67, 68, []byte("xyz"))
	if err != nil || len(pkt) != 20+8+3 || Checksum(0, pkt[:20]) != 0 || binary.BigEndian.Uint16(pkt[22:24]) != 68 {
		t.Errorf("control: %x, %v", pkt, err)
	}
}

// Delegations keeps the length as sent: a length over 128 is an invalid prefix with its length,
// for the caller to refuse, and 0 is ::/0, which the relay refuses too.
func TestDelegationsLengths(t *testing.T) {
	iapd := func(length byte) []byte {
		pfx := binary.BigEndian.AppendUint32(nil, 100)
		pfx = binary.BigEndian.AppendUint32(pfx, 200)
		pfx = append(pfx, length)
		a := netip.MustParseAddr("2001:db8:66::").As16()
		pfx = append(pfx, a[:]...)
		pd := append(make([]byte, 12), MarshalOpts6([]Opt6{{Code: OptIAPrefix, Data: pfx}})...)
		return append([]byte{Reply6, 1, 2, 3}, MarshalOpts6([]Opt6{{Code: OptIAPD, Data: pd}})...)
	}
	if d := Delegations(iapd(200)); len(d) != 1 || d[0].Prefix.IsValid() || d[0].Len != 200 {
		t.Errorf("length 200: %+v", d)
	}
	if d := Delegations(iapd(0)); len(d) != 1 || d[0].Prefix != netip.MustParsePrefix("::/0") || d[0].Len != 0 {
		t.Errorf("length 0: %+v", d)
	}
	if d := Delegations(iapd(48)); len(d) != 1 || d[0].Prefix != netip.MustParsePrefix("2001:db8:66::/48") || d[0].Valid != 200 {
		t.Errorf("control, length 48: %+v", d)
	}
}
