// Package listeners reads the kernel's listening sockets: TCP sockets in LISTEN and bound,
// unconnected UDP sockets, both families, with the process that owns each. It reads sock_diag, the
// kernel's own socket table, so a wildcard bind, a bind to one address and a dual-stack socket
// (which takes IPv4 too, as v4-mapped) are told apart as the kernel has them (UPD-LISTEN-1).
package listeners

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sort"
)

// Socket is one listening socket.
type Socket struct {
	Proto string // tcp or udp
	// Addr is the bound address. The unspecified address (0.0.0.0 or ::) is a wildcard bind.
	Addr netip.Addr
	Port uint16
	// Dual says an IPv6 wildcard socket that also takes IPv4 (not IPV6_V6ONLY): the kernel
	// delivers IPv4 to it as v4-mapped.
	Dual    bool
	UID     uint32
	Inode   uint32
	PID     int    // 0 when no process holds it, or none could be found
	Process string // the process's name, or ""
}

// Wildcard says the socket is bound to every address.
func (s Socket) Wildcard() bool { return s.Addr.IsUnspecified() }

// Family is ipv4, ipv6, or both for a dual-stack wildcard.
func (s Socket) Family() string {
	switch {
	case s.Dual:
		return "both"
	case s.Addr.Is4():
		return "ipv4"
	}
	return "ipv6"
}

// ID is a stable name for the socket: protocol, address and port.
func (s Socket) ID() string {
	return s.Proto + " " + netip.AddrPortFrom(s.Addr, s.Port).String()
}

const (
	sockDiagByFamily = 20
	skV6OnlyAttr     = 11 // INET_DIAG_SKV6ONLY
	diagMsgLen       = 72 // struct inet_diag_msg
	tcpClose         = 7
	tcpListen        = 10
)

// ParseDiag reads one sock_diag reply (a struct inet_diag_msg and its attributes) for a protocol.
// It returns false for a socket that isn't listening: a TCP socket not in LISTEN, or a UDP socket
// with a peer.
func ParseDiag(proto string, data []byte) (Socket, bool) {
	if len(data) < diagMsgLen {
		return Socket{}, false
	}
	family, state := data[0], data[1]
	switch proto {
	case "tcp":
		if state != tcpListen {
			return Socket{}, false
		}
	case "udp":
		if state != tcpClose || binary.BigEndian.Uint16(data[6:8]) != 0 {
			return Socket{}, false
		}
	default:
		return Socket{}, false
	}
	s := Socket{Proto: proto, Port: binary.BigEndian.Uint16(data[4:6]), UID: binary.LittleEndian.Uint32(data[64:68]), Inode: binary.LittleEndian.Uint32(data[68:72])}
	switch family {
	case 2:
		s.Addr = netip.AddrFrom4([4]byte(data[8:12]))
	case 10:
		a := netip.AddrFrom16([16]byte(data[8:24]))
		v6only := false
		for rest := data[diagMsgLen:]; len(rest) >= 4; {
			n := int(binary.LittleEndian.Uint16(rest[0:2]))
			if n < 4 || n > len(rest) {
				break
			}
			if binary.LittleEndian.Uint16(rest[2:4]) == skV6OnlyAttr && n >= 5 {
				v6only = rest[4] != 0
			}
			n = (n + 3) &^ 3
			if n >= len(rest) {
				break
			}
			rest = rest[n:]
		}
		if a.Is4In6() {
			// Bound to one IPv4 address through an IPv6 socket.
			s.Addr = a.Unmap()
		} else {
			s.Addr = a
			s.Dual = a.IsUnspecified() && !v6only
		}
	default:
		return Socket{}, false
	}
	return s, true
}

// Sort orders sockets by protocol, address and port.
func Sort(l []Socket) {
	sort.Slice(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if c := a.Addr.Compare(b.Addr); c != 0 {
			return c < 0
		}
		return a.Port < b.Port
	})
}

// EphemeralRange is the ports the kernel hands out to clients, from ip_local_port_range, or its
// default when that can't be read.
func EphemeralRange() (lo, hi uint16) {
	lo, hi = 32768, 60999
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return
	}
	var a, z int
	if n, _ := fmt.Sscanf(string(b), "%d %d", &a, &z); n == 2 && a > 0 && z >= a && z < 65536 {
		lo, hi = uint16(a), uint16(z)
	}
	return
}
