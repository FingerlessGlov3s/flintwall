//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// ifIndex is an interface's number, by the ioctl the addon sandbox allows every addon. Go's own lookup
// by name (net.InterfaceByName, a zone such as fe80::1%lan0) reads the interface table over netlink,
// which the sandbox refuses; the number it is given instead needs no lookup.
func ifIndex(name string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, ifr); err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	return int(ifr.Uint32()), nil
}

// listenSSDP opens SSDP's socket on one interface, by its number: the group joined there and multicasts
// from this socket leaving by it, with socket options only (net.ListenMulticastUDP finds the interface's
// address over netlink, which an addon may not).
func listenSSDP(network, _ string, ifindex int, group *net.UDPAddr) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = joinGroup(int(fd), network, ifindex, group.IP) }); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(group.IP.String(), strconv.Itoa(group.Port)))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func joinGroup(fd int, network string, ifindex int, group net.IP) error {
	if network == "udp6" {
		var m syscall.IPv6Mreq
		copy(m.Multiaddr[:], group.To16())
		m.Interface = uint32(ifindex)
		if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, &m); err != nil {
			return fmt.Errorf("joining %s on interface %d: %w", group, ifindex, err)
		}
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifindex)
	}
	var m syscall.IPMreqn
	copy(m.Multiaddr[:], group.To4())
	m.Ifindex = int32(ifindex)
	if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &m); err != nil {
		return fmt.Errorf("joining %s on interface %d: %w", group, ifindex, err)
	}
	return syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Ifindex: int32(ifindex)})
}
