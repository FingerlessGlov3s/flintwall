// Package traffic reads flows off an interface for /tool/traffic (A-1537). The parser and the aggregation
// here are plain Go with no system calls, so they can be fuzzed with hostile packets; the ring that
// feeds them is in source_linux.go. Everything that comes from the wire is untrusted: every read is
// bounds-checked, and a packet that does not parse is counted, not guessed at.
package traffic

import (
	"encoding/binary"
	"net/netip"
)

// Ethertypes and protocol numbers the parser knows.
const (
	EtherIPv4 = 0x0800
	EtherIPv6 = 0x86dd
	EtherVLAN = 0x8100
	EtherQinQ = 0x88a8
	EtherARP  = 0x0806

	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
	ProtoSCTP   = 132
	ProtoUDPLit = 136

	protoHopByHop = 0
	protoRouting  = 43
	protoFragment = 44
	protoESP      = 50
	protoAH       = 51
	protoNoNext   = 59
	protoDestOpts = 60
)

// Direction of a packet, from the packet socket's packet type.
const (
	DirRX = "rx"
	DirTX = "tx"
)

// Packet is what the parser reads from the first bytes of a packet.
type Packet struct {
	EtherType uint16
	Family    int // 4, 6, or 0 for something that isn't IP
	Src, Dst  netip.Addr
	IPProto   uint8
	HasProto  bool
	SPort     uint16
	DPort     uint16
	HasPorts  bool
	ICMPType  uint8
	ICMPCode  uint8
	HasICMP   bool
	DSCP      uint8
	VLAN      int // -1 for none
	Len       int // the packet's length on the wire, as the kernel says
	Dir       string
	Fragment  bool // a fragment past the first: it has no ports
	Truncated bool // the headers run past what was captured
}

// Parse reads a packet that starts at the network header (a packet socket of type SOCK_DGRAM), with the
// ethertype the kernel gave, the VLAN from the kernel's aux data (-1 for none), the packet's wire length
// and its direction. It never fails: what it can't read is left unset and Truncated says so.
func Parse(ether uint16, data []byte, vlan, wireLen int, dir string) Packet {
	p := Packet{EtherType: ether, VLAN: vlan, Len: wireLen, Dir: dir}
	// One inner 802.1Q tag: the kernel took the outer one off already (QinQ and the like).
	for tags := 0; (p.EtherType == EtherVLAN || p.EtherType == EtherQinQ) && tags < 2; tags++ {
		if len(data) < 4 {
			p.Truncated = true
			return p
		}
		if p.VLAN < 0 {
			p.VLAN = int(binary.BigEndian.Uint16(data[0:2]) & 0x0fff)
		}
		p.EtherType = binary.BigEndian.Uint16(data[2:4])
		data = data[4:]
	}
	switch p.EtherType {
	case EtherIPv4:
		parseIPv4(&p, data)
	case EtherIPv6:
		parseIPv6(&p, data)
	}
	return p
}

func parseIPv4(p *Packet, b []byte) {
	if len(b) < 20 || b[0]>>4 != 4 {
		p.Truncated = true
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 {
		p.Truncated = true
		return
	}
	p.Family = 4
	p.DSCP = b[1] >> 2
	p.IPProto, p.HasProto = b[9], true
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	if frag := binary.BigEndian.Uint16(b[6:8]) & 0x1fff; frag != 0 {
		p.Fragment = true
		return
	}
	if ihl > len(b) {
		p.Truncated = true
		return
	}
	transport(p, b[ihl:])
}

func parseIPv6(p *Packet, b []byte) {
	if len(b) < 40 || b[0]>>4 != 6 {
		p.Truncated = true
		return
	}
	p.Family = 6
	// The traffic class is the low 4 bits of byte 0 and the high 4 of byte 1; DSCP is its top 6.
	p.DSCP = ((b[0]&0x0f)<<4 | b[1]>>4) >> 2
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	next := b[6]
	rest := b[40:]
	// The chain of extension headers, as far as the captured bytes go. It is bounded, so a packet made
	// of nothing else costs a few reads.
	for hops := 0; hops < 16; hops++ {
		switch next {
		case protoHopByHop, protoRouting, protoDestOpts:
			if len(rest) < 8 {
				p.IPProto, p.HasProto, p.Truncated = next, true, true
				return
			}
			size := (int(rest[1]) + 1) * 8
			if size > len(rest) {
				p.IPProto, p.HasProto, p.Truncated = next, true, true
				return
			}
			next, rest = rest[0], rest[size:]
		case protoAH:
			if len(rest) < 8 {
				p.IPProto, p.HasProto, p.Truncated = next, true, true
				return
			}
			size := (int(rest[1]) + 2) * 4
			if size > len(rest) {
				p.IPProto, p.HasProto, p.Truncated = next, true, true
				return
			}
			next, rest = rest[0], rest[size:]
		case protoFragment:
			if len(rest) < 8 {
				p.IPProto, p.HasProto, p.Truncated = next, true, true
				return
			}
			if binary.BigEndian.Uint16(rest[2:4])>>3 != 0 {
				p.IPProto, p.HasProto, p.Fragment = rest[0], true, true
				return
			}
			next, rest = rest[0], rest[8:]
		case protoESP, protoNoNext:
			p.IPProto, p.HasProto = next, true
			return
		default:
			p.IPProto, p.HasProto = next, true
			transport(p, rest)
			return
		}
	}
	p.IPProto, p.HasProto, p.Truncated = next, true, true
}

func transport(p *Packet, b []byte) {
	switch p.IPProto {
	case ProtoTCP, ProtoUDP, ProtoSCTP, ProtoUDPLit:
		if len(b) < 4 {
			p.Truncated = true
			return
		}
		p.SPort, p.DPort, p.HasPorts = binary.BigEndian.Uint16(b[0:2]), binary.BigEndian.Uint16(b[2:4]), true
	case ProtoICMP, ProtoICMPv6:
		if len(b) < 2 {
			p.Truncated = true
			return
		}
		p.ICMPType, p.ICMPCode, p.HasICMP = b[0], b[1], true
	}
}
