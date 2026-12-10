package wire

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

var t0 = time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

type mapper struct {
	*table.Table
	ext  netip.Addr
	code table.Code
}

func (m *mapper) Map(r table.Request) (table.Mapping, table.Code) { return m.Table.Map(r, t0) }
func (m *mapper) DeleteAll(d netip.Addr, p, n string)            { m.Table.DeleteAll(d, p, n) }
func (m *mapper) External() (netip.Addr, table.Code)              { return m.ext, m.code }
func (m *mapper) Epoch() uint32                                   { return 1234 }
func (m *mapper) Now() time.Time                                  { return t0 }

func newMapper() *mapper {
	s := table.Defaults()
	s.IPv6Pinholes = true
	s.Served = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	return &mapper{Table: table.New(s), ext: netip.MustParseAddr("203.0.113.1")}
}

var (
	both = Enabled{NATPMP: true, PCP: true}
	dev  = netip.MustParseAddr("192.0.2.20")
	dev6 = netip.MustParseAddr("2001:db8:1::20")
)

func natpmpMap(op byte, in, sugg uint16, life uint32) []byte {
	b := []byte{0, op, 0, 0}
	b = binary.BigEndian.AppendUint16(b, in)
	b = binary.BigEndian.AppendUint16(b, sugg)
	return binary.BigEndian.AppendUint32(b, life)
}

// NAT-PMP: the external address, a mapping with its lifetime capped, delete, and the refusals.
func TestNATPMP(t *testing.T) {
	m := newMapper()
	r := Handle(m, both, []byte{0, 0}, dev)
	if len(r) != 12 || r[1] != 128 || binary.BigEndian.Uint16(r[2:]) != 0 || binary.BigEndian.Uint32(r[4:]) != 1234 || netip.AddrFrom4([4]byte(r[8:12])) != m.ext {
		t.Fatalf("address: %v", r)
	}
	r = Handle(m, both, natpmpMap(2, 6881, 6881, 86400), dev)
	if len(r) != 16 || r[1] != 130 || binary.BigEndian.Uint16(r[2:]) != 0 || binary.BigEndian.Uint16(r[10:]) != 6881 || binary.BigEndian.Uint32(r[12:]) != 7200 {
		t.Fatalf("map: %v", r)
	}
	if m.Mappings["tcp 192.0.2.20:6881"] == nil {
		t.Fatal("not in the table")
	}
	r = Handle(m, both, natpmpMap(2, 6881, 0, 0), dev)
	if binary.BigEndian.Uint16(r[2:]) != 0 || len(m.Mappings) != 0 {
		t.Fatalf("delete: %v %v", r, m.Mappings)
	}
	// Outside what's served: refused (2).
	if r := Handle(m, both, natpmpMap(1, 6881, 0, 3600), netip.MustParseAddr("198.51.100.9")); binary.BigEndian.Uint16(r[2:]) != 2 {
		t.Fatalf("outside: %v", r)
	}
	// No usable external address: network failure (3), and the address answer says so too.
	m.code = table.NetworkFailure
	if r := Handle(m, both, natpmpMap(1, 6881, 0, 3600), dev); binary.BigEndian.Uint16(r[2:]) != 3 {
		t.Fatalf("no external: %v", r)
	}
	if r := Handle(m, both, []byte{0, 0}, dev); binary.BigEndian.Uint16(r[2:]) != 3 {
		t.Fatalf("no external address: %v", r)
	}
	m.code = table.OK
	if r := Handle(m, both, []byte{0, 9}, dev); r[1] != 137 || binary.BigEndian.Uint16(r[2:]) != 5 {
		t.Fatalf("unknown opcode: %v", r)
	}
	if r := Handle(m, both, natpmpMap(1, 6881, 0, 3600), dev6); r != nil {
		t.Fatal("NAT-PMP over IPv6 answered")
	}
	if r := Handle(m, Enabled{PCP: true}, natpmpMap(1, 6881, 0, 3600), dev); binary.BigEndian.Uint16(r[2:]) != 1 || len(m.Mappings) != 0 {
		t.Fatalf("NAT-PMP off: %v", r)
	}
}

func pcpMap(client netip.Addr, proto byte, in, sugg uint16, life uint32, opts ...byte) []byte {
	b := []byte{2, 1, 0, 0}
	b = binary.BigEndian.AppendUint32(b, life)
	c := client.As16()
	b = append(b, c[:]...)
	b = append(b, []byte("nonce-123456")...)
	b = append(b, proto, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, in)
	b = binary.BigEndian.AppendUint16(b, sugg)
	b = append(b, make([]byte, 16)...)
	return append(b, opts...)
}

func result(r []byte) int { return int(r[3]) }

// PCP MAP on both families: IPv4 translated to the external address, IPv6 a pinhole on the
// device's own address and port; another device's address is ADDRESS_MISMATCH, with its own as
// the control; wildcards, THIRD_PARTY and FILTER refused; PREFER_FAILURE honoured.
func TestPCP(t *testing.T) {
	m := newMapper()
	r := Handle(m, both, pcpMap(dev, 17, 6881, 0, 3600), dev)
	if len(r) != 60 || r[1] != 0x81 || result(r) != 0 || binary.BigEndian.Uint32(r[4:]) != 3600 || binary.BigEndian.Uint32(r[8:]) != 1234 {
		t.Fatalf("map v4: %v", r)
	}
	if string(r[24:36]) != "nonce-123456" || binary.BigEndian.Uint16(r[42:]) != 6881 || netip.AddrFrom16([16]byte(r[44:60])).Unmap() != m.ext {
		t.Fatalf("map v4 data: %v", r[24:])
	}
	r = Handle(m, both, pcpMap(dev6, 6, 8443, 9443, 3600), dev6)
	if result(r) != 0 || binary.BigEndian.Uint16(r[42:]) != 8443 || netip.AddrFrom16([16]byte(r[44:60])) != dev6 {
		t.Fatalf("pinhole: %v", r)
	}
	if r := Handle(m, both, pcpMap(netip.MustParseAddr("192.0.2.21"), 17, 7000, 0, 3600), dev); result(r) != int(table.AddressMismatch) {
		t.Fatalf("another's address: %d", result(r))
	}
	if r := Handle(m, both, pcpMap(dev, 0, 0, 0, 3600), dev); result(r) != int(table.NotAuthorized) {
		t.Fatalf("all protocols: %d", result(r))
	}
	if r := Handle(m, both, pcpMap(dev, 17, 0, 0, 3600), dev); result(r) != int(table.NotAuthorized) {
		t.Fatalf("all ports: %d", result(r))
	}
	third := append([]byte{1, 0, 0, 16}, make([]byte, 16)...)
	if r := Handle(m, both, pcpMap(dev, 17, 7001, 0, 3600, third...), dev); result(r) != 5 {
		t.Fatalf("THIRD_PARTY: %d", result(r))
	}
	if r := Handle(m, both, pcpMap(dev, 17, 7002, 0, 3600, 3, 0, 0, 20), dev); result(r) != 6 {
		t.Fatalf("an option running off the end: %d", result(r))
	}
	m.Map(table.Request{Proto: "tcp", Source: netip.MustParseAddr("192.0.2.22"), Internal: netip.MustParseAddr("192.0.2.22"), InternalPort: 8080, Lifetime: time.Hour})
	if r := Handle(m, both, pcpMap(dev, 6, 8080, 8080, 3600, 2, 0, 0, 0), dev); result(r) != int(table.CannotProvide) {
		t.Fatalf("PREFER_FAILURE: %d", result(r))
	}
	if r := Handle(m, both, pcpMap(dev, 6, 8080, 8080, 3600), dev); result(r) != 0 || binary.BigEndian.Uint16(r[42:]) == 8080 {
		t.Fatalf("without PREFER_FAILURE, another port: %v", r)
	}
	if r := Handle(m, both, pcpMap(dev, 132, 7003, 0, 3600), dev); result(r) != int(table.UnsuppProtocol) {
		t.Fatalf("SCTP: %d", result(r))
	}
	peer := pcpMap(dev, 17, 7004, 0, 3600)
	peer[1] = 2
	if r := Handle(m, both, peer, dev); result(r) != 4 {
		t.Fatalf("PEER: %d", result(r))
	}
	if r := Handle(m, both, []byte{1, 1, 0, 0}, dev); result(r) != 1 {
		t.Fatalf("version 1: %v", r)
	}
	if r := Handle(m, both, pcpMap(dev, 17, 7005, 0, 3600)[:58], dev); result(r) != 3 {
		t.Fatalf("not a multiple of 4: %v", r)
	}
	n := len(m.Mappings)
	if r := Handle(m, both, pcpMap(dev, 17, 6881, 0, 0), dev); result(r) != 0 || len(m.Mappings) != n-1 {
		t.Fatalf("delete: %v", r)
	}
	if r := Handle(m, Enabled{NATPMP: true}, pcpMap(dev, 17, 6881, 0, 3600), dev); r[0] != 0 || binary.BigEndian.Uint16(r[2:]) != 1 {
		t.Fatalf("PCP off: %v", r)
	}
	if a := PCPAnnounce(m); len(a) != 24 || a[1] != 0x80 || binary.BigEndian.Uint32(a[8:]) != 1234 {
		t.Fatalf("announce: %v", a)
	}
}

// A NAT-PMP packet whose opcode has the top bit set is a response, which is dropped and
// never answered, whether NAT-PMP is on or off, so two responders never answer each other. The
// controls: a request is answered, and an unknown request opcode gets result 5.
func TestNATPMPResponseIsNeverAnswered(t *testing.T) {
	m := newMapper()
	for _, on := range []Enabled{both, {PCP: true}, {NATPMP: true}, {}} {
		for _, op := range []byte{0x80, 0x81, 0x82, 0x83, 0xff} {
			if r := Handle(m, on, []byte{0, op}, dev); r != nil {
				t.Errorf("opcode %d, %+v: answered %v", op, on, r)
			}
		}
	}
	// What an answer looks like to the other responder: handed back and forth, it ends at once.
	pkt := []byte{0, 0x80}
	for i := 0; i < 3 && pkt != nil; i++ {
		pkt = Handle(m, both, pkt, dev)
	}
	if pkt != nil {
		t.Errorf("a response was answered, and the answer again: %v", pkt)
	}
	if r := Handle(m, both, []byte{0, 0}, dev); len(r) != 12 || r[1] != 0x80 {
		t.Errorf("control: the external address request: %v", r)
	}
	if r := Handle(m, both, []byte{0, 3}, dev); len(r) != 8 || r[1] != 0x83 || binary.BigEndian.Uint16(r[2:]) != 5 {
		t.Errorf("control: an unknown request opcode: %v", r)
	}
	if r := Handle(m, Enabled{PCP: true}, []byte{0, 0}, dev); r == nil || binary.BigEndian.Uint16(r[2:]) != 1 {
		t.Errorf("control: NAT-PMP off still says unsupported to a request: %v", r)
	}
}

func pcpMapNonce(nonce string, client netip.Addr, proto byte, in, sugg uint16, life uint32) []byte {
	b := pcpMap(client, proto, in, sugg, life)
	copy(b[24:36], nonce)
	return b
}

// A MAP for a mapping made with another nonce changes nothing (NOT_AUTHORIZED), IPv4 and
// IPv6, for a refresh and for a delete; the same nonce is the control.
func TestPCPNonceIsChecked(t *testing.T) {
	for _, c := range []struct {
		name  string
		d     netip.Addr
		proto byte
		key   string
	}{{"IPv4", dev, 17, "udp 192.0.2.20:6881"}, {"IPv6", dev6, 17, "udp [2001:db8:1::20]:6881"}} {
		m := newMapper()
		if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", c.d, c.proto, 6881, 0, 600), c.d); result(r) != 0 {
			t.Fatalf("%s: map: %v", c.name, r)
		}
		mp := m.Mappings[c.key]
		if mp == nil {
			t.Fatalf("%s: no mapping at %s: %v", c.name, c.key, m.Mappings)
		}
		exp := mp.Expires
		if r := Handle(m, both, pcpMapNonce("nonce-BBBBBB", c.d, c.proto, 6881, 0, 3600), c.d); result(r) != int(table.NotAuthorized) {
			t.Errorf("%s: a refresh with another nonce: %d", c.name, result(r))
		}
		if !m.Mappings[c.key].Expires.Equal(exp) || m.Mappings[c.key].Nonce != "6e6f6e63652d414141414141" {
			t.Errorf("%s: the refresh with another nonce changed the mapping: %+v", c.name, m.Mappings[c.key])
		}
		if r := Handle(m, both, pcpMapNonce("nonce-BBBBBB", c.d, c.proto, 6881, 0, 0), c.d); result(r) != int(table.NotAuthorized) || m.Mappings[c.key] == nil {
			t.Errorf("%s: a delete with another nonce: %d, kept %v", c.name, result(r), m.Mappings[c.key] != nil)
		}
		if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", c.d, c.proto, 6881, 0, 3600), c.d); result(r) != 0 {
			t.Errorf("%s: control, a refresh with the same nonce: %d", c.name, result(r))
		}
		if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", c.d, c.proto, 6881, 0, 0), c.d); result(r) != 0 || m.Mappings[c.key] != nil {
			t.Errorf("%s: control, a delete with the same nonce: %d", c.name, result(r))
		}
	}
}

// A MAP with lifetime 0 and internal port 0 deletes the device's mappings of that protocol
// (protocol 0: of both), and only its own, and only those of the nonce.
func TestPCPDeleteAll(t *testing.T) {
	m := newMapper()
	other := netip.MustParseAddr("192.0.2.21")
	for _, a := range []struct {
		d     netip.Addr
		proto byte
		port  uint16
	}{{dev, 17, 7001}, {dev, 17, 7002}, {dev, 6, 7003}, {other, 17, 7001}} {
		if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", a.d, a.proto, a.port, 0, 600), a.d); result(r) != 0 {
			t.Fatalf("map %v: %v", a, r)
		}
	}
	if r := Handle(m, both, pcpMapNonce("nonce-BBBBBB", dev, 17, 0, 0, 0), dev); result(r) != 0 || len(m.Mappings) != 4 {
		t.Errorf("another nonce: %d, %d left (want all 4)", result(r), len(m.Mappings))
	}
	r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", dev, 17, 0, 0, 0), dev)
	if len(r) != 60 || result(r) != 0 || len(m.Mappings) != 2 || m.Mappings["tcp 192.0.2.20:7003"] == nil || m.Mappings["udp 192.0.2.21:7001"] == nil {
		t.Errorf("delete all of udp: %v, left %v", r, m.Mappings)
	}
	if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", dev, 0, 0, 0, 0), dev); result(r) != 0 || len(m.Mappings) != 1 || m.Mappings["udp 192.0.2.21:7001"] == nil {
		t.Errorf("delete all of every protocol: %d, left %v", result(r), m.Mappings)
	}
	// Control: a lifetime above 0 with port 0 is still a refused wildcard.
	if r := Handle(m, both, pcpMapNonce("nonce-AAAAAA", dev, 17, 0, 0, 600), dev); result(r) != int(table.NotAuthorized) {
		t.Errorf("control: port 0 with a lifetime: %d", result(r))
	}
}
