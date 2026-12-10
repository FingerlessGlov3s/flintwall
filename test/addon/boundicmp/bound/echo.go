// Package bound sends ICMP and ICMPv6 echo requests from a ping socket bound to one interface with
// SO_BINDTODEVICE, as an addon without capabilities can, and reads what came back: the reply, or the
// ICMP error the kernel queued with IP_RECVERR or IPV6_RECVERR, which names the router that sent it.
// A traceroute is the same probe with a rising hop limit.
//
// It's a test of how a bound socket meets the box's routing, not a monitoring tool: the box's own
// checks are /routing/check's.
package bound

import (
	"encoding/binary"
	"net/netip"
)

// ICMP types this package sends and reads.
const (
	echoRequest4, echoReply4 = 8, 0
	echoRequest6, echoReply6 = 128, 129
)

// Origins of a queued error, from the kernel's SO_EE_ORIGIN_*.
const (
	originLocal = 1
	originICMP  = 2
	originICMP6 = 3
)

// Result is one probe's outcome, as the addon logs it and the lab test reads it.
type Result struct {
	Dev    string `json:"dev"`             // the interface the socket was bound to, empty if unbound
	Dst    string `json:"dst"`             // where the probe went
	TTL    int    `json:"ttl,omitempty"`   // the hop limit it was sent with, 0 for the kernel's
	Seq    int    `json:"seq"`             // its sequence number
	// Outcome is reply, icmp-error, send-error, socket-error or timeout.
	Outcome string `json:"outcome"`
	// From is the reply's source, or the address the error quotes as its sender (the offender): for
	// a hop limit that ran out, the router at that hop.
	From     string  `json:"from,omitempty"`
	RTTms    float64 `json:"rtt-ms,omitempty"`
	Errno    string  `json:"errno,omitempty"`  // the send's error, or the queued error's
	Origin   string  `json:"origin,omitempty"` // icmp, icmp6 or local, for a queued error
	ICMPType int     `json:"icmp-type,omitempty"`
	ICMPCode int     `json:"icmp-code,omitempty"`
}

// BuildEcho is an echo request as a ping socket takes it: the kernel writes the identifier, and the
// checksum, so both are left zero.
func BuildEcho(v6 bool, seq int, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = echoRequest4
	if v6 {
		b[0] = echoRequest6
	}
	binary.BigEndian.PutUint16(b[6:], uint16(seq))
	copy(b[8:], payload)
	return b
}

// ParseEcho reads an ICMP message a ping socket returned: whether it's an echo reply of this family,
// and its sequence number.
func ParseEcho(v6 bool, b []byte) (seq int, reply bool) {
	if len(b) < 8 || b[1] != 0 {
		return 0, false
	}
	want := byte(echoReply4)
	if v6 {
		want = echoReply6
	}
	return int(binary.BigEndian.Uint16(b[6:])), b[0] == want
}

// QuotedSeq is the sequence number of the echo request an error quotes, which recvmsg returns from
// the error queue as the data: the request's own ICMP header onwards.
func QuotedSeq(v6 bool, b []byte) (int, bool) {
	if len(b) < 8 || b[1] != 0 {
		return 0, false
	}
	want := byte(echoRequest4)
	if v6 {
		want = echoRequest6
	}
	return int(binary.BigEndian.Uint16(b[6:])), b[0] == want
}

// ExtErr is struct sock_extended_err, with the offender's address that follows it.
type ExtErr struct {
	Errno          uint32
	Origin         uint8
	Type, Code     uint8
	Info, Data     uint32
	Offender       netip.Addr // invalid when the kernel gave none (a local error)
	OffenderFamily uint16
}

// OriginName names an origin as Result.Origin does.
func (e ExtErr) OriginName() string {
	switch e.Origin {
	case originLocal:
		return "local"
	case originICMP:
		return "icmp"
	case originICMP6:
		return "icmp6"
	}
	return "other"
}

// TimeExceeded says whether an error is a router's hop limit running out: ICMP type 11, or ICMPv6
// type 3.
func TimeExceeded(r Result) bool {
	return (r.Origin == "icmp" && r.ICMPType == 11) || (r.Origin == "icmp6" && r.ICMPType == 3)
}

const (
	afInet  = 2
	afInet6 = 10
)

// ParseExtErr reads an IP_RECVERR or IPV6_RECVERR control message's data. The struct is in the
// host's byte order (the box is x86_64, little-endian), and the offender's sockaddr follows it, its
// family first, in host order, and its address in network order. A family of 0 is no offender.
func ParseExtErr(b []byte) (ExtErr, bool) {
	if len(b) < 16 {
		return ExtErr{}, false
	}
	le := binary.LittleEndian
	e := ExtErr{Errno: le.Uint32(b[0:]), Origin: b[4], Type: b[5], Code: b[6], Info: le.Uint32(b[8:]), Data: le.Uint32(b[12:])}
	sa := b[16:]
	if len(sa) < 2 {
		return e, true
	}
	e.OffenderFamily = le.Uint16(sa)
	switch e.OffenderFamily {
	case afInet:
		if len(sa) >= 8 {
			e.Offender = netip.AddrFrom4([4]byte(sa[4:8]))
		}
	case afInet6:
		// family, port, flowinfo, then the address
		if len(sa) >= 24 {
			e.Offender = netip.AddrFrom16([16]byte(sa[8:24]))
		}
	}
	return e, true
}
