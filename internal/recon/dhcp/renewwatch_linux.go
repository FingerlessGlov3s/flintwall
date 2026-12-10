//go:build linux

package dhcp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// WatchReplies implements ReplyWatcher: a UDP socket on port 68 of every address, which takes the
// broadcasts a socket bound to the lease's address does not (A-5481). Its replies are kept to those
// that came in on iface (IP_PKTINFO) and are addressed to its hardware address. It is not bound to the
// device: the kernel gives a unicast datagram to the socket that matches best, and a device-bound
// wildcard would score with dhcpcd's address-bound socket and could take its ACK. Unbound, dhcpcd's
// socket always wins a unicast reply, and a broadcast goes to both. SO_REUSEADDR as dhcpcd's own.
func (p *proc) WatchReplies(ctx context.Context, iface string) (<-chan ServerReply, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	if len(ifi.HardwareAddr) == 0 {
		return nil, errors.New(iface + " has no hardware address")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (<-chan ServerReply, error) {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return fail(err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
		return fail(err)
	}
	// A short receive timeout, so the loop sees the end of ctx.
	tv := unix.NsecToTimeval(int64(200 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fail(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 68}); err != nil {
		return fail(err)
	}
	out := make(chan ServerReply, 8)
	go func() {
		defer close(out)
		defer unix.Close(fd)
		buf := make([]byte, 1500)
		oob := make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo))
		for ctx.Err() == nil {
			n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if pktIfindex(oob[:oobn]) != ifi.Index {
				continue
			}
			var src netip.Addr
			if sa, ok := from.(*unix.SockaddrInet4); ok {
				src = netip.AddrFrom4(sa.Addr)
			}
			r, ok := parseServerReply(buf[:n], ifi.HardwareAddr, src)
			if !ok {
				continue
			}
			select {
			case out <- r:
			default:
			}
		}
	}()
	return out, nil
}

// pktIfindex is the interface index of an IP_PKTINFO control message, 0 when there is none.
func pktIfindex(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo {
			// struct in_pktinfo { int ipi_ifindex; ... } in host order.
			return int(int32(binary.NativeEndian.Uint32(m.Data[:4])))
		}
	}
	return 0
}
