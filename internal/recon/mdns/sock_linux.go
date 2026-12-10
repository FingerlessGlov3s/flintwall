//go:build linux

package mdns

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	group4 = [4]byte{224, 0, 0, 251}
	group6 = netip.MustParseAddr("ff02::fb").As16()
)

type sock struct {
	fd     int
	fam    int
	mu     sync.Mutex // one sender at a time, as each send sets the interface first
	closed atomic.Bool
	gone   chan struct{}
}

// openConn opens a family's socket on port 5353 for every address, as answers sent to the box's
// own address come there too. The multicast loop stays on: what the relay sends comes back to it
// from its own address, and the own-address check is what keeps two rules from looping, so it's
// always exercised. TTL and hop limit 255, as RFC 6762 asks.
func openConn(fam int) (conn, error) {
	domain := unix.AF_INET
	if fam == 6 {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	fail := func(what string, err error) (conn, error) {
		unix.Close(fd)
		return nil, errors.New("mdns relay: " + what + ": " + err.Error())
	}
	for _, o := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, o, 1); err != nil {
			return fail("socket option", err)
		}
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return fail("receive timeout", err)
	}
	if fam == 4 {
		for o, v := range map[int]int{unix.IP_PKTINFO: 1, unix.IP_RECVTTL: 1, unix.IP_MULTICAST_TTL: 255, unix.IP_TTL: 255, unix.IP_MULTICAST_LOOP: 1, unix.IP_MULTICAST_ALL: 0} {
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, o, v); err != nil {
				return fail("IPv4 option", err)
			}
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: Port}); err != nil {
			return fail("binding 0.0.0.0:5353", err)
		}
	} else {
		for o, v := range map[int]int{unix.IPV6_V6ONLY: 1, unix.IPV6_RECVPKTINFO: 1, unix.IPV6_RECVHOPLIMIT: 1, unix.IPV6_MULTICAST_HOPS: 255, unix.IPV6_UNICAST_HOPS: 255, unix.IPV6_MULTICAST_LOOP: 1, unix.IPV6_MULTICAST_ALL: 0} {
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, o, v); err != nil {
				return fail("IPv6 option", err)
			}
		}
		if err := unix.Bind(fd, &unix.SockaddrInet6{Port: Port}); err != nil {
			return fail("binding [::]:5353", err)
		}
	}
	return &sock{fd: fd, fam: fam, gone: make(chan struct{})}, nil
}

func (s *sock) join(idx int) error {
	if s.fam == 4 {
		return unix.SetsockoptIPMreqn(s.fd, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, &unix.IPMreqn{Multiaddr: group4, Ifindex: int32(idx)})
	}
	return unix.SetsockoptIPv6Mreq(s.fd, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, &unix.IPv6Mreq{Multiaddr: group6, Interface: uint32(idx)})
}

func (s *sock) leave(idx int) error {
	if s.fam == 4 {
		return unix.SetsockoptIPMreqn(s.fd, unix.IPPROTO_IP, unix.IP_DROP_MEMBERSHIP, &unix.IPMreqn{Multiaddr: group4, Ifindex: int32(idx)})
	}
	return unix.SetsockoptIPv6Mreq(s.fd, unix.IPPROTO_IPV6, unix.IPV6_LEAVE_GROUP, &unix.IPv6Mreq{Multiaddr: group6, Interface: uint32(idx)})
}

var errClosed = errors.New("mdns relay: socket closed")

func (s *sock) recv() ([]byte, int, int, netip.AddrPort, bool, error) {
	if s.closed.Load() {
		unix.Close(s.fd)
		close(s.gone)
		return nil, 0, 0, netip.AddrPort{}, false, errClosed
	}
	buf := make([]byte, 9000)
	oob := make([]byte, 256)
	n, oobn, _, from, err := unix.Recvmsg(s.fd, buf, oob, 0)
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return nil, 0, 0, netip.AddrPort{}, false, nil
		}
		return nil, 0, 0, netip.AddrPort{}, false, err
	}
	idx, ttl := controlInfo(oob[:oobn])
	var src netip.AddrPort
	switch a := from.(type) {
	case *unix.SockaddrInet4:
		src = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *unix.SockaddrInet6:
		src = netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port))
	default:
		return nil, 0, 0, netip.AddrPort{}, false, nil
	}
	return buf[:n], idx, ttl, src, true, nil
}

// controlInfo reads the arrival interface and the TTL or hop limit from a packet's control
// messages. A missing one is 0 for the interface and -1 for the TTL, which the core drops.
func controlInfo(oob []byte) (idx, ttl int) {
	ttl = -1
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, -1
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo:
			idx = int((*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0])).Ifindex)
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			idx = int((*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0])).Ifindex)
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_TTL && len(m.Data) >= 4:
			ttl = int(*(*int32)(unsafe.Pointer(&m.Data[0])))
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_HOPLIMIT && len(m.Data) >= 4:
			ttl = int(*(*int32)(unsafe.Pointer(&m.Data[0])))
		}
	}
	return idx, ttl
}

func (s *sock) send(idx int, data []byte) error {
	if s.closed.Load() {
		return errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fam == 4 {
		if err := unix.SetsockoptIPMreqn(s.fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Ifindex: int32(idx)}); err != nil {
			return err
		}
		return unix.Sendto(s.fd, data, 0, &unix.SockaddrInet4{Port: Port, Addr: group4})
	}
	if err := unix.SetsockoptInt(s.fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, idx); err != nil {
		return err
	}
	return unix.Sendto(s.fd, data, 0, &unix.SockaddrInet6{Port: Port, Addr: group6, ZoneId: uint32(idx)})
}

// close marks the socket closed. The reader closes the descriptor itself, within a second, so it
// can't be reused by another socket while a read is still waiting on it.
func (s *sock) close() error {
	s.closed.Store(true)
	select {
	case <-s.gone:
	case <-time.After(3 * time.Second):
	}
	return nil
}

// oneShot sends a query from a port of its own on one interface, and reads the unicast answers
// that come back to that port until wait is up (RFC 6762 section 6.7).
func oneShot(ctx context.Context, fam, idx int, query []byte, wait time.Duration) ([]answer, error) {
	domain := unix.AF_INET
	if fam == 6 {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000})
	if fam == 4 {
		unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255)
		if err := unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Ifindex: int32(idx)}); err != nil {
			return nil, err
		}
		err = unix.Sendto(fd, query, 0, &unix.SockaddrInet4{Port: Port, Addr: group4})
	} else {
		unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255)
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, idx); err != nil {
			return nil, err
		}
		err = unix.Sendto(fd, query, 0, &unix.SockaddrInet6{Port: Port, Addr: group6, ZoneId: uint32(idx)})
	}
	if err != nil {
		return nil, err
	}
	var out []answer
	deadline := time.Now().Add(wait)
	buf := make([]byte, 9000)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		var src netip.Addr
		switch a := from.(type) {
		case *unix.SockaddrInet4:
			src = netip.AddrFrom4(a.Addr)
		case *unix.SockaddrInet6:
			src = netip.AddrFrom16(a.Addr)
		}
		if m, err := Parse(buf[:n]); err == nil && m.Response() {
			out = append(out, answer{src: src, msg: m})
		}
	}
	return out, nil
}
