package ha

import (
	"fmt"
	"io"
	"net"

	"golang.org/x/sys/unix"
)

// JoinVRRPGroup holds this box's membership of the VRRP group, 224.0.0.18 or ff02::12, on an
// interface: a UDP socket that joins it and is never read or bound, so it takes no packets. Closing
// it leaves the group. It returns the interface's index, which a rejoin follows.
func JoinVRRPGroup(iface string, family int) (io.Closer, int, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, 0, err
	}
	if family == 4 {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return nil, 0, err
		}
		m := &unix.IPMreqn{Multiaddr: [4]byte{224, 0, 0, 18}, Ifindex: int32(ifi.Index)}
		if err := unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, m); err != nil {
			unix.Close(fd)
			return nil, 0, fmt.Errorf("joining 224.0.0.18 on %s: %w", iface, err)
		}
		return fdCloser(fd), ifi.Index, nil
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	m := &unix.IPv6Mreq{Interface: uint32(ifi.Index)}
	copy(m.Multiaddr[:], net.ParseIP("ff02::12").To16())
	if err := unix.SetsockoptIPv6Mreq(fd, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, m); err != nil {
		unix.Close(fd)
		return nil, 0, fmt.Errorf("joining ff02::12 on %s: %w", iface, err)
	}
	return fdCloser(fd), ifi.Index, nil
}

type fdCloser int

func (f fdCloser) Close() error { return unix.Close(int(f)) }
