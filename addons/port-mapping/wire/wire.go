// Package wire is NAT-PMP (RFC 6886) and PCP (RFC 6887) on their shared port, 5351: a datagram in,
// the answer out, with the mapping decided by the instance's table. Both are small and fixed in
// layout, so they're written here rather than taken from a library (A-113 keeps a daemon that
// writes its own tables out).
package wire

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// Port is the server's port; clients listen for announcements on 5350.
const (
	Port          = 5351
	ClientPort    = 5350
	maxPCP        = 1100
	pcpVersion    = 2
	opAnnounce    = 0
	opMap         = 1
	opPeer        = 2
	optThirdPty   = 1
	optPreferFail = 2
	optFilter     = 3
)

// Mapper is the instance answering.
type Mapper interface {
	Map(r table.Request) (table.Mapping, table.Code)
	DeleteAll(dev netip.Addr, proto, nonce string)
	// External is the external IPv4 address mappings are reached on, or why there's none usable.
	External() (netip.Addr, table.Code)
	// Epoch is seconds since mapping state began, reset when it's lost or the address changes.
	Epoch() uint32
	Now() time.Time
}

// Enabled says which protocols are on.
type Enabled struct{ NATPMP, PCP bool }

// Handle answers one datagram from src. nil means no answer, as for something that isn't a
// request.
func Handle(m Mapper, on Enabled, pkt []byte, src netip.Addr) []byte {
	src = src.Unmap()
	if len(pkt) < 2 {
		return nil
	}
	switch pkt[0] {
	case 0:
		if !src.Is4() {
			return nil // NAT-PMP is IPv4 alone
		}
		if pkt[1] >= 0x80 {
			// A response (RFC 6886 3.5): dropped, never answered. An answer to one is a response too, so
			// two responders on a LAN would answer each other for ever from one forged packet.
			return nil
		}
		if !on.NATPMP {
			return natpmpHeader(pkt[1], 1, m.Epoch()) // unsupported version: a PCP client falls back no further
		}
		return natpmp(m, pkt, src)
	case 1, pcpVersion:
		if !on.PCP {
			if pkt[0] == pcpVersion && on.NATPMP && src.Is4() {
				return natpmpHeader(0, 1, m.Epoch()) // tells the client to use NAT-PMP
			}
			return nil
		}
		return pcp(m, pkt, src)
	}
	if on.PCP {
		return pcpError(m, pkt, 1) // UNSUPP_VERSION
	}
	return nil
}

func lifeLeft(m Mapper, mp table.Mapping) uint32 {
	d := mp.Expires.Sub(m.Now())
	if d < 0 {
		return 0
	}
	return uint32((d + time.Second/2) / time.Second)
}

// natpmpCode is a table code as NAT-PMP says it: 2 refused, 3 network failure, 4 out of
// resources.
func natpmpCode(c table.Code) uint16 {
	switch c {
	case table.OK:
		return 0
	case table.NetworkFailure:
		return 3
	case table.NoResources, table.UserExQuota, table.CannotProvide:
		return 4
	case table.UnsuppProtocol:
		return 5
	}
	return 2
}

func natpmpHeader(op byte, result uint16, epoch uint32) []byte {
	b := []byte{0, op | 0x80}
	b = binary.BigEndian.AppendUint16(b, result)
	return binary.BigEndian.AppendUint32(b, epoch)
}

// NATPMPAddress is the external address answer, which is also what's announced to 224.0.0.1:5350
// when the address or epoch changes.
func NATPMPAddress(m Mapper) []byte {
	ext, c := m.External()
	b := natpmpHeader(0, natpmpCode(c), m.Epoch())
	if c != table.OK {
		return append(b, 0, 0, 0, 0)
	}
	return append(b, ext.AsSlice()...)
}

func natpmp(m Mapper, pkt []byte, src netip.Addr) []byte {
	op := pkt[1]
	switch op {
	case 0:
		return NATPMPAddress(m)
	case 1, 2:
	default:
		return natpmpHeader(op, 5, m.Epoch())
	}
	if len(pkt) < 12 {
		return nil
	}
	proto := map[byte]string{1: "udp", 2: "tcp"}[op]
	in := binary.BigEndian.Uint16(pkt[4:])
	sugg := binary.BigEndian.Uint16(pkt[6:])
	life := binary.BigEndian.Uint32(pkt[8:])
	reply := func(code uint16, ext uint16, life uint32) []byte {
		b := natpmpHeader(op, code, m.Epoch())
		b = binary.BigEndian.AppendUint16(b, in)
		b = binary.BigEndian.AppendUint16(b, ext)
		return binary.BigEndian.AppendUint32(b, life)
	}
	if life == 0 && in == 0 {
		m.DeleteAll(src, proto, "")
		return reply(0, 0, 0)
	}
	if life > 0 {
		if _, c := m.External(); c != table.OK {
			return reply(natpmpCode(c), 0, 0)
		}
	}
	mp, c := m.Map(table.Request{Proto: proto, Source: src, Internal: src, InternalPort: in, SuggestedExternal: sugg,
		Lifetime: time.Duration(life) * time.Second, Via: "nat-pmp"})
	if c != table.OK {
		return reply(natpmpCode(c), 0, 0)
	}
	if life == 0 {
		return reply(0, 0, 0)
	}
	return reply(0, mp.ExternalPort, lifeLeft(m, mp))
}

// pcpErrorLife is how long a client should wait before asking again: short for what may clear
// soon, long for a refusal.
func pcpErrorLife(code int) uint32 {
	switch table.Code(code) {
	case table.NoResources, table.UserExQuota, table.NetworkFailure, table.CannotProvide:
		return 30
	}
	return 1800
}

func pcpHeader(op byte, result int, life, epoch uint32) []byte {
	b := []byte{pcpVersion, op | 0x80, 0, byte(result)}
	b = binary.BigEndian.AppendUint32(b, life)
	b = binary.BigEndian.AppendUint32(b, epoch)
	return append(b, make([]byte, 12)...)
}

// pcpError answers with a result code and the request's opcode data copied back, as far as
// there is any.
func pcpError(m Mapper, pkt []byte, code int) []byte {
	op := byte(0)
	if len(pkt) > 1 {
		op = pkt[1] & 0x7f
	}
	b := pcpHeader(op, code, pcpErrorLife(code), m.Epoch())
	if op == opMap && len(pkt) >= 24+36 {
		b = append(b, pkt[24:60]...)
	}
	return b
}

// PCPAnnounce is the unsolicited ANNOUNCE sent to 224.0.0.1:5350 and [ff02::1]:5350 when the epoch
// resets.
func PCPAnnounce(m Mapper) []byte { return pcpHeader(opAnnounce, 0, 0, m.Epoch()) }

func pcp(m Mapper, pkt []byte, src netip.Addr) []byte {
	if pkt[0] != pcpVersion {
		return pcpError(m, pkt, 1) // UNSUPP_VERSION
	}
	if len(pkt) < 24 || len(pkt) > maxPCP || len(pkt)%4 != 0 {
		return pcpError(m, pkt, 3) // MALFORMED_REQUEST
	}
	if pkt[1]&0x80 != 0 {
		return nil // a response, not a request
	}
	op := pkt[1] & 0x7f
	life := binary.BigEndian.Uint32(pkt[4:])
	client, _ := netip.AddrFromSlice(pkt[8:24])
	client = client.Unmap()
	switch op {
	case opAnnounce:
		return pcpHeader(opAnnounce, 0, 0, m.Epoch())
	case opMap:
	case opPeer:
		return pcpError(m, pkt, 4) // UNSUPP_OPCODE: PEER is Later
	default:
		return pcpError(m, pkt, 4)
	}
	if len(pkt) < 60 {
		return pcpError(m, pkt, 3)
	}
	if client != src {
		return pcpError(m, pkt, int(table.AddressMismatch))
	}
	data := pkt[24:60]
	preferFailure := false
	for off := 60; off < len(pkt); {
		if off+4 > len(pkt) {
			return pcpError(m, pkt, 6) // MALFORMED_OPTION
		}
		code := pkt[off]
		l := int(binary.BigEndian.Uint16(pkt[off+2:]))
		padded := (l + 3) &^ 3
		if off+4+padded > len(pkt) {
			return pcpError(m, pkt, 6)
		}
		switch {
		case code == optPreferFail && l == 0:
			preferFailure = true
		case code == optThirdPty, code == optFilter, code < 128:
			// THIRD_PARTY is never served (RFC 6887 13.1); FILTER is Later.
			return pcpError(m, pkt, 5) // UNSUPP_OPTION
		}
		off += 4 + padded
	}
	nonce := data[0:12]
	proto := map[byte]string{6: "tcp", 17: "udp"}[data[12]]
	in := binary.BigEndian.Uint16(data[16:])
	sugg := binary.BigEndian.Uint16(data[18:])
	if life == 0 && in == 0 && (data[12] == 0 || proto != "") {
		// RFC 6887 15: a MAP with lifetime 0 and internal port 0 deletes every mapping of the device for
		// that protocol, or for all of them with protocol 0. Only the device's own, and only the ones
		// made with this nonce.
		protos := []string{proto}
		if data[12] == 0 {
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			m.DeleteAll(src, p, hex.EncodeToString(nonce))
		}
		b := pcpHeader(opMap, 0, 0, m.Epoch())
		b = append(b, nonce...)
		b = append(b, data[12], 0, 0, 0, 0, 0, 0, 0)
		return append(b, make([]byte, 16)...)
	}
	if data[12] == 0 {
		return pcpError(m, pkt, int(table.NotAuthorized)) // every protocol: a wildcard
	}
	if proto == "" {
		return pcpError(m, pkt, int(table.UnsuppProtocol))
	}
	var ext netip.Addr
	if src.Is4() && life > 0 {
		var c table.Code
		if ext, c = m.External(); c != table.OK {
			return pcpError(m, pkt, int(c))
		}
	}
	mp, c := m.Map(table.Request{Proto: proto, Source: src, Internal: client, InternalPort: in, SuggestedExternal: sugg,
		Lifetime: time.Duration(life) * time.Second, PreferFailure: preferFailure, Via: "pcp", Nonce: hex.EncodeToString(nonce)})
	if c != table.OK {
		return pcpError(m, pkt, int(c))
	}
	left := uint32(0)
	if life > 0 {
		left = lifeLeft(m, mp)
	}
	if src.Is6() {
		ext = src // a pinhole: the device's own address and port
	}
	b := pcpHeader(opMap, 0, left, m.Epoch())
	b = append(b, nonce...)
	b = append(b, data[12], 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, in)
	b = binary.BigEndian.AppendUint16(b, mp.ExternalPort)
	if ext.IsValid() {
		e := ext.As16() // IPv4 as IPv4-mapped, as PCP writes it
		b = append(b, e[:]...)
	} else {
		b = append(b, make([]byte, 16)...)
	}
	return b
}
