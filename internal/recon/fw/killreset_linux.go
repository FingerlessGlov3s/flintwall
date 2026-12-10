//go:build linux

package fw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// sock_diag's message types and TCP's states, from linux/sock_diag.h and net/tcp_states.h.
const (
	sockDiagByFamily = 20
	sockDestroy      = 21
	tcpListen        = 10
)

// destroyStates are the TCP states a kill's reset destroys a socket in: open ones, where tcp_abort
// sends the far end a reset. A listener, a time-wait socket and a request socket are never touched.
var destroyStates = map[uint8]bool{1: true, 2: true, 3: true, 4: true, 5: true, 8: true, 9: true, 11: true}

// diagID is inet_diag_sockid, local end first.
func diagID(local, remote netip.AddrPort, cookie []byte) []byte {
	b := make([]byte, 48)
	binary.BigEndian.PutUint16(b[0:], local.Port())
	binary.BigEndian.PutUint16(b[2:], remote.Port())
	copy(b[4:20], local.Addr().Unmap().AsSlice())
	copy(b[20:36], remote.Addr().Unmap().AsSlice())
	// idiag_if 0; the cookie as the kernel gave it, or "no cookie".
	if cookie != nil {
		copy(b[40:48], cookie)
	} else {
		binary.NativeEndian.PutUint32(b[40:], 0xffffffff)
		binary.NativeEndian.PutUint32(b[44:], 0xffffffff)
	}
	return b
}

// diagReq is inet_diag_req_v2 for one TCP socket.
func diagReq(local, remote netip.AddrPort, cookie []byte) []byte {
	fam := byte(unix.AF_INET6)
	if local.Addr().Unmap().Is4() {
		fam = unix.AF_INET
	}
	b := []byte{fam, unix.IPPROTO_TCP, 0, 0, 0xff, 0xff, 0xff, 0xff}
	return append(b, diagID(local, remote, cookie)...)
}

// destroySocket destroys the box's own TCP socket from local to remote, and says whether there was
// one. The socket is looked up first and destroyed by the kernel's cookie for it, so only that
// socket can go: a lookup by address finds a listener when no connection matches, and a listener
// is never destroyed (its state, and its far port of 0, rule it out).
var destroySocket = func(local, remote netip.AddrPort) (bool, error) {
	c, err := netlink.Dial(unix.NETLINK_INET_DIAG, nil)
	if err != nil {
		return false, err
	}
	defer c.Close()
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request}, Data: diagReq(local, remote, nil)})
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cookie []byte
	for _, m := range msgs {
		d := m.Data
		if m.Header.Type != sockDiagByFamily || len(d) < 52 {
			continue
		}
		state := d[1]
		sport, dport := binary.BigEndian.Uint16(d[4:]), binary.BigEndian.Uint16(d[6:])
		if state == tcpListen || !destroyStates[state] || sport != local.Port() || dport != remote.Port() {
			continue
		}
		cookie = append([]byte{}, d[44:52]...)
	}
	if cookie == nil {
		return false, nil
	}
	_, err = c.Execute(netlink.Message{Header: netlink.Header{Type: sockDestroy, Flags: netlink.Request | netlink.Acknowledge}, Data: diagReq(local, remote, cookie)})
	if errors.Is(err, unix.ENOENT) {
		return false, nil // it closed meanwhile
	}
	return err == nil, err
}

// sendProbe sends a bare SYN from src to dst at the link layer, by the route and neighbour the box
// would use for dst. A packet socket is past the box's own rules and conntrack: the SYN is not the
// flow's, is not translated, and no output policy can drop it.
var sendProbe = func(src, dst netip.AddrPort) error {
	d := dst.Addr().Unmap()
	opts := &vnl.RouteGetOptions{}
	if own, err := boxAddresses(); err == nil && own(src.Addr()) {
		// The box's own address as the source: the routing rules by source pick the way out it was
		// translated for.
		opts.SrcAddr = net.IP(src.Addr().Unmap().AsSlice())
	}
	rs, err := vnl.RouteGetWithOptions(net.IP(d.AsSlice()), opts)
	if err != nil {
		return fmt.Errorf("no route to %s: %w", d, err)
	}
	if len(rs) == 0 || rs[0].LinkIndex == 0 {
		return fmt.Errorf("no route to %s", d)
	}
	if rs[0].Type == unix.RTN_LOCAL {
		return fmt.Errorf("%s is the box's own", d)
	}
	link, err := vnl.LinkByIndex(rs[0].LinkIndex)
	if err != nil {
		return err
	}
	hop := d
	if g, ok := netip.AddrFromSlice(rs[0].Gw); ok && g.IsValid() && !g.IsUnspecified() {
		hop = g.Unmap()
	}
	var hw net.HardwareAddr
	attrs := link.Attrs()
	switch {
	case attrs.EncapType == "ether" && len(attrs.HardwareAddr) == 6:
		fam := unix.AF_INET6
		if hop.Is4() {
			fam = unix.AF_INET
		}
		ns, err := vnl.NeighList(rs[0].LinkIndex, fam)
		if err != nil {
			return err
		}
		for _, n := range ns {
			if a, ok := netip.AddrFromSlice(n.IP); ok && a.Unmap() == hop && len(n.HardwareAddr) == 6 && n.State&(vnl.NUD_INCOMPLETE|vnl.NUD_FAILED) == 0 {
				hw = n.HardwareAddr
				break
			}
		}
		if hw == nil {
			return fmt.Errorf("no neighbour entry for %s on %s", hop, attrs.Name)
		}
	case len(attrs.HardwareAddr) == 0:
		// A point-to-point link (PPP, WireGuard, a tun) has no link address.
	default:
		return fmt.Errorf("a probe can't be sent on %s, a %s link", attrs.Name, attrs.EncapType)
	}
	proto := uint16(unix.ETH_P_IPV6)
	if d.Is4() {
		proto = unix.ETH_P_IP
	}
	be := proto<<8 | proto>>8 // the socket takes the protocol in network order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(be))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Protocol: be, Ifindex: rs[0].LinkIndex, Halen: uint8(len(hw))}
	copy(sa.Addr[:], hw)
	return unix.Sendto(fd, probePacket(src, dst, rand.Uint32()), 0, sa)
}

// flowOfConn is a Conn as the tuples conntrack deletes it by.
func flowOfConn(c *Conn) conntrack.Flow {
	return conntrack.Flow{
		TupleOrig:  conntrack.Tuple{IP: conntrack.IPTuple{SourceAddress: c.Src, DestinationAddress: c.Dst}, Proto: conntrack.ProtoTuple{Protocol: c.ProtoNum, SourcePort: c.SrcPort, DestinationPort: c.DstPort}},
		TupleReply: conntrack.Tuple{IP: conntrack.IPTuple{SourceAddress: c.ReplySrc, DestinationAddress: c.ReplyDst}, Proto: conntrack.ProtoTuple{Protocol: c.ProtoNum, SourcePort: c.ReplySrcPort, DestinationPort: c.ReplyDstPort}},
		Zone:       c.Zone,
	}
}

// deleteConns deletes each connection by its tuples, as killWalk does.
var deleteConns = func(cs []Conn) (int, error) {
	del := make([]conntrack.Flow, len(cs))
	for i := range cs {
		del[i] = flowOfConn(&cs[i])
	}
	return deleteFlows(del)
}
