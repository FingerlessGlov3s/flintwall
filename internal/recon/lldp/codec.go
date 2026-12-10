// Package lldp is LLDP for /system/lldp: IEEE 802.1AB's frames, a neighbour table and a socket for each
// physical port (A-1539). The codec is our own, as mDNS's is, and treats every frame as hostile: each
// TLV is read inside the frame's length and a bad one ends the frame, not the process.
package lldp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// Group is the nearest-bridge multicast address LLDP uses, and EtherType its ethertype.
var Group = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}

const EtherType = 0x88cc

// TLV types.
const (
	tlvEnd      = 0
	tlvChassis  = 1
	tlvPort     = 2
	tlvTTL      = 3
	tlvPortDesc = 4
	tlvSysName  = 5
	tlvSysDesc  = 6
	tlvCaps     = 7
	tlvMgmt     = 8
	tlvOrg      = 127
)

// Chassis ID and Port ID subtypes (802.1AB tables 8-2 and 8-3).
const (
	SubChassisMAC  = 4
	SubPortMAC     = 3
	SubPortIfName  = 5
	SubChassisName = 7
)

// Capabilities bits.
const (
	CapBridge = 1 << 2
	CapRouter = 1 << 4
)

var (
	ouiDot1 = [3]byte{0x00, 0x80, 0xc2}
	ouiDot3 = [3]byte{0x00, 0x12, 0x0f}
)

// MaxTTL is the largest TTL a frame carries.
const MaxTTL = 65535

// ID is a Chassis ID or a Port ID: a subtype and 1 to 255 bytes.
type ID struct {
	Subtype byte
	Value   []byte
}

// ChassisString shows a Chassis ID, and PortString a Port ID. The two lists of subtypes differ
// (802.1AB tables 8-2 and 8-3: a chassis' network address is subtype 5 and a port's is 4, the interface
// name is 6 and 5), so each is read by its own: a MAC as a MAC, an address as an address, text as text,
// anything else as hex, always escaped.
func (i ID) ChassisString() string { return i.show(4, 5, []byte{1, 2, 3, 6, 7}) }

// PortString is the Port ID's.
func (i ID) PortString() string { return i.show(3, 4, []byte{1, 2, 5, 7}) }

func (i ID) show(macSub, addrSub byte, text []byte) string {
	switch {
	case i.Subtype == macSub && len(i.Value) == 6:
		return net.HardwareAddr(i.Value).String() + " (mac)"
	case i.Subtype == addrSub && len(i.Value) > 1:
		// An IANA address family number, then the address.
		if a, ok := netip.AddrFromSlice(i.Value[1:]); ok && (i.Value[0] == 1 && a.Is4() || i.Value[0] == 2 && a.Is6()) {
			return a.String() + " (address)"
		}
	case slices.Contains(text, i.Subtype):
		return Escape(string(i.Value)) + fmt.Sprintf(" (subtype %d)", i.Subtype)
	}
	return fmt.Sprintf("%x (subtype %d)", i.Value, i.Subtype)
}

func (i ID) key() string { return fmt.Sprintf("%d/%x", i.Subtype, i.Value) }

// Frame is what an LLDPDU holds.
type Frame struct {
	Chassis, Port ID
	TTL           uint16
	PortDesc      []byte
	SysName       []byte
	SysDesc       []byte
	HasCaps       bool
	Caps, Enabled uint16
	Mgmt          []netip.Addr
	PVID          uint16
	HasPVID       bool
	MACPHY        string
	MaxFrame      uint16
	// Unknown counts TLVs that were not decoded; TLVsDiscarded those dropped for a wrong length.
	Unknown, TLVsDiscarded int
}

// Errors from Decode. Every one is a frame to count and drop.
var (
	ErrShort      = errors.New("the frame is too short")
	ErrNotLLDP    = errors.New("the frame is not an LLDP frame")
	ErrMandatory  = errors.New("the first three TLVs are not chassis ID, port ID and TTL")
	ErrTLVLength  = errors.New("a TLV runs past the end of the frame")
	ErrBadMandate = errors.New("a mandatory TLV has a length that is not allowed")
)

// Decode reads a whole Ethernet frame. It never reads past the slice it is given.
func Decode(b []byte) (src net.HardwareAddr, f Frame, err error) {
	if len(b) < 14 {
		return nil, f, ErrShort
	}
	if binary.BigEndian.Uint16(b[12:14]) != EtherType || !bytes.Equal(b[0:6], Group) {
		return nil, f, ErrNotLLDP
	}
	src = net.HardwareAddr(append([]byte(nil), b[6:12]...))
	f, err = DecodePDU(b[14:])
	return src, f, err
}

// DecodePDU reads the TLVs of an LLDPDU.
func DecodePDU(p []byte) (Frame, error) {
	var f Frame
	seen := 0 // the mandatory TLVs, in order
	for len(p) > 0 {
		if len(p) < 2 {
			return f, ErrTLVLength
		}
		h := binary.BigEndian.Uint16(p[0:2])
		typ, n := int(h>>9), int(h&0x1ff)
		p = p[2:]
		if n > len(p) {
			return f, ErrTLVLength
		}
		v := p[:n]
		p = p[n:]
		if seen < 3 {
			want := []int{tlvChassis, tlvPort, tlvTTL}[seen]
			if typ != want {
				return f, ErrMandatory
			}
			switch typ {
			case tlvChassis, tlvPort:
				if n < 2 || n > 256 {
					return f, ErrBadMandate
				}
				id := ID{Subtype: v[0], Value: append([]byte(nil), v[1:]...)}
				if typ == tlvChassis {
					f.Chassis = id
				} else {
					f.Port = id
				}
			case tlvTTL:
				if n != 2 {
					return f, ErrBadMandate
				}
				f.TTL = binary.BigEndian.Uint16(v)
			}
			seen++
			continue
		}
		switch typ {
		case tlvEnd:
			return f, nil
		case tlvChassis, tlvPort, tlvTTL:
			return f, ErrMandatory // a second one
		case tlvPortDesc, tlvSysName, tlvSysDesc:
			if n > 255 {
				f.TLVsDiscarded++
				continue
			}
			s := append([]byte(nil), v...)
			switch typ {
			case tlvPortDesc:
				f.PortDesc = s
			case tlvSysName:
				f.SysName = s
			default:
				f.SysDesc = s
			}
		case tlvCaps:
			if n != 4 {
				f.TLVsDiscarded++
				continue
			}
			f.HasCaps, f.Caps, f.Enabled = true, binary.BigEndian.Uint16(v[0:2]), binary.BigEndian.Uint16(v[2:4])
		case tlvMgmt:
			if a, ok := decodeMgmt(v); ok {
				if len(f.Mgmt) < 8 {
					f.Mgmt = append(f.Mgmt, a)
				}
			} else {
				f.Unknown++
			}
		case tlvOrg:
			if n < 4 {
				f.TLVsDiscarded++
				continue
			}
			oui, sub, info := [3]byte{v[0], v[1], v[2]}, v[3], v[4:]
			switch {
			case oui == ouiDot1 && sub == 1 && len(info) == 2:
				f.PVID, f.HasPVID = binary.BigEndian.Uint16(info), true
			case oui == ouiDot3 && sub == 1 && len(info) == 5:
				f.MACPHY = fmt.Sprintf("autoneg %s, advertised 0x%04x, mau %d", map[bool]string{true: "on", false: "off"}[info[0]&2 != 0], binary.BigEndian.Uint16(info[1:3]), binary.BigEndian.Uint16(info[3:5]))
			case oui == ouiDot3 && sub == 4 && len(info) == 2:
				f.MaxFrame = binary.BigEndian.Uint16(info)
			default:
				f.Unknown++
			}
		default:
			f.Unknown++
		}
	}
	if seen < 3 {
		return f, ErrMandatory
	}
	return f, nil
}

// decodeMgmt reads a Management Address TLV's address: the string length, the subtype (1 IPv4, 2 IPv6)
// and the address. Other subtypes are not decoded.
func decodeMgmt(v []byte) (netip.Addr, bool) {
	if len(v) < 2 {
		return netip.Addr{}, false
	}
	l := int(v[0])
	if l < 2 || l > len(v)-1 {
		return netip.Addr{}, false
	}
	sub, addr := v[1], v[2:1+l]
	switch {
	case sub == 1 && len(addr) == 4:
		return netip.AddrFrom4([4]byte(addr)), true
	case sub == 2 && len(addr) == 16:
		return netip.AddrFrom16([16]byte(addr)), true
	}
	return netip.Addr{}, false
}

// Sent is what a port sends.
type Sent struct {
	SrcMAC   net.HardwareAddr
	Chassis  net.HardwareAddr // 6 bytes
	Port     ID
	TTL      uint16
	PortDesc string
	SysName  string
	SysDesc  string
	Bridge   bool
	Mgmt     []netip.Addr
	IfIndex  uint32
}

func tlv(typ int, v []byte) []byte {
	h := make([]byte, 2, 2+len(v))
	binary.BigEndian.PutUint16(h, uint16(typ)<<9|uint16(len(v)))
	return append(h, v...)
}

func clip(s string, n int) []byte {
	if len(s) > n {
		s = s[:n]
	}
	return []byte(s)
}

// Encode builds an Ethernet frame to the LLDP group. A TTL of 0 is a shutdown frame, which carries the
// mandatory TLVs only (802.1AB 9.2.1.5).
func Encode(s Sent) []byte {
	b := append(append([]byte(nil), Group...), s.SrcMAC...)
	b = append(b, byte(EtherType>>8), byte(EtherType&0xff))
	b = append(b, tlv(tlvChassis, append([]byte{SubChassisMAC}, s.Chassis...))...)
	b = append(b, tlv(tlvPort, append([]byte{s.Port.Subtype}, s.Port.Value...))...)
	b = append(b, tlv(tlvTTL, []byte{byte(s.TTL >> 8), byte(s.TTL)})...)
	if s.TTL != 0 {
		if s.PortDesc != "" {
			b = append(b, tlv(tlvPortDesc, clip(s.PortDesc, 255))...)
		}
		if s.SysName != "" {
			b = append(b, tlv(tlvSysName, clip(s.SysName, 255))...)
		}
		if s.SysDesc != "" {
			b = append(b, tlv(tlvSysDesc, clip(s.SysDesc, 255))...)
		}
		caps := uint16(CapRouter)
		if s.Bridge {
			caps |= CapBridge
		}
		b = append(b, tlv(tlvCaps, []byte{byte(caps >> 8), byte(caps), byte(caps >> 8), byte(caps)})...)
		for _, a := range s.Mgmt {
			a = a.Unmap()
			sub := byte(1)
			if a.Is6() {
				sub = 2
			}
			ab := a.AsSlice()
			v := append([]byte{byte(1 + len(ab)), sub}, ab...)
			// Interface numbering: ifIndex (2), then the number, then an empty OID.
			v = append(v, 2, byte(s.IfIndex>>24), byte(s.IfIndex>>16), byte(s.IfIndex>>8), byte(s.IfIndex), 0)
			b = append(b, tlv(tlvMgmt, v)...)
		}
	}
	return append(b, tlv(tlvEnd, nil)...)
}

// Escape shows text from the network with every control character as a visible escape.
func Escape(s string) string {
	out := make([]rune, 0, len(s))
	var esc func(r rune)
	esc = func(r rune) { out = append(out, []rune(fmt.Sprintf(`\x%02x`, r))...) }
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			esc(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			if r < 0x100 {
				esc(r)
			}
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
			out = append(out, []rune(fmt.Sprintf(`\u%04x`, r))...)
		case r == 0xfffd:
			out = append(out, '?')
		default:
			out = append(out, r)
		}
	}
	return string(out)
}
