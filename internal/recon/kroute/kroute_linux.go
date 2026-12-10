//go:build linux

package kroute

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Dump reads the routes of a family, and returns a copy of each message keep accepts. A table other than 0 and a
// protocol other than 0 are asked of the kernel (strict checking, which a kernel without it ignores) and checked again
// here, so the answer is the same either way (cloned routes are left out, as the netlink library does). keep sees the raw rtmsg and its attributes, and may be nil to keep all.
// A dump the kernel interrupts with a change is read again, up to five times.
func Dump(fam int, table uint32, proto uint8, keep func(m []byte) bool) ([][]byte, error) {
	var out [][]byte
	var err error
	for try := 0; try < 5; try++ {
		out = out[:0]
		err = dumpOnce(fam, table, proto, func(m []byte) {
			if table != 0 && Table(m) != table || proto != 0 && m[5] != proto || binary.NativeEndian.Uint32(m[8:12])&unix.RTM_F_CLONED != 0 {
				return
			}
			if keep == nil || keep(m) {
				out = append(out, append([]byte(nil), m...))
			}
		})
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func dumpOnce(fam int, table uint32, proto uint8, f func(m []byte)) error {
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	m := nl.NewRtMsg()
	m.Family = uint8(fam)
	m.Protocol = proto
	if table > 0 && table < 256 {
		m.Table = uint8(table)
	} else {
		m.Table = unix.RT_TABLE_UNSPEC
	}
	req.AddData(m)
	if table >= 256 {
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, nl.Uint32Attr(table)))
	}
	if s, err := nl.Subscribe(unix.NETLINK_ROUTE); err == nil {
		defer s.Close()
		s.SetSendTimeout(&nl.SocketTimeoutTv)
		s.SetReceiveTimeout(&nl.SocketTimeoutTv)
		if unix.SetsockoptInt(s.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1) != nil {
			// A kernel without strict checking answers with every table and protocol: the callers' check above covers it, and so
			// do the rtmsg fields it ignores.
			m.Table, m.Protocol = unix.RT_TABLE_UNSPEC, 0
		}
		req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: s}}
		return req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
			if len(msg) >= 12 {
				f(msg)
			}
			return true
		})
	}
	return req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
		if len(msg) >= 12 {
			f(msg)
		}
		return true
	})
}

// Attr is the value of the first attribute of a type, and whether it is there.
func Attr(m []byte, typ uint16) ([]byte, bool) {
	as, err := nl.ParseRouteAttr(m[12:])
	if err != nil {
		return nil, false
	}
	for _, a := range as {
		if a.Attr.Type == typ {
			return a.Value, true
		}
	}
	return nil, false
}

// Table is the route's table: its RTA_TABLE, or the header's field.
func Table(m []byte) uint32 {
	if v, ok := Attr(m, unix.RTA_TABLE); ok && len(v) >= 4 {
		return binary.NativeEndian.Uint32(v)
	}
	return uint32(m[4])
}

// Dst is the route's destination prefix, the zero prefix of the family when it has none (a default route).
func Dst(m []byte, fam int) netip.Prefix {
	bits := int(m[1])
	zero := netip.IPv4Unspecified()
	if fam == unix.AF_INET6 {
		zero = netip.IPv6Unspecified()
	}
	if v, ok := Attr(m, unix.RTA_DST); ok {
		if a, ok := netip.AddrFromSlice(v); ok {
			return netip.PrefixFrom(a, bits)
		}
	}
	return netip.PrefixFrom(zero, bits)
}

// Hop is one next hop of a route: its interface index, its gateway (invalid for none) and its flags.
type Hop struct {
	Index int
	Gw    netip.Addr
	Flags uint32
}

// Hops are the route's next hops: each of a multipath route's, or the one the route carries itself, whose flags are the
// route's own.
func Hops(m []byte) []Hop {
	attrs, err := nl.ParseRouteAttr(m[12:])
	if err != nil {
		return nil
	}
	flags := binary.NativeEndian.Uint32(m[8:12])
	var one Hop
	one.Flags = flags
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.RTA_OIF:
			if len(a.Value) >= 4 {
				one.Index = int(int32(binary.NativeEndian.Uint32(a.Value)))
			}
		case unix.RTA_GATEWAY:
			one.Gw, _ = netip.AddrFromSlice(a.Value)
		case unix.RTA_MULTIPATH:
			var out []Hop
			v := a.Value
			for len(v) >= unix.SizeofRtNexthop {
				l := int(binary.NativeEndian.Uint16(v[0:2]))
				if l < unix.SizeofRtNexthop || l > len(v) {
					break
				}
				h := Hop{Flags: uint32(v[2]), Index: int(int32(binary.NativeEndian.Uint32(v[4:8])))}
				if sub, err := nl.ParseRouteAttr(v[unix.SizeofRtNexthop:l]); err == nil {
					for _, s := range sub {
						if s.Attr.Type == unix.RTA_GATEWAY {
							h.Gw, _ = netip.AddrFromSlice(s.Value)
						}
					}
				}
				out = append(out, h)
				v = v[(l+3)&^3:]
			}
			return out
		}
	}
	return []Hop{one}
}
