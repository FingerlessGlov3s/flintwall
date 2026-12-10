//go:build linux

package tool

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func isPerm(err error) bool { return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) }

// wolSendUDP sends one datagram from a socket bound to the interface, with broadcast allowed.
func wolSendUDP(iface string, dst netip.AddrPort, pkt []byte) error {
	family := unix.AF_INET
	if dst.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
		return fmt.Errorf("can't bind to %s: %v", iface, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
		return err
	}
	if family == unix.AF_INET {
		sa := &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
		return unix.Sendto(fd, pkt, 0, sa)
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	sa := &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	if dst.Addr().IsLinkLocalUnicast() || dst.Addr().IsLinkLocalMulticast() || dst.Addr().IsMulticast() {
		sa.ZoneId = uint32(ifc.Index)
	}
	return unix.Sendto(fd, pkt, 0, sa)
}

// wolSendEthernet sends the frame on an AF_PACKET socket bound to the interface.
func wolSendEthernet(iface string, dst net.HardwareAddr, frame []byte) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	proto := uint16(wolEtherType)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(proto)))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifc.Index, Halen: 6}
	copy(sa.Addr[:], dst)
	return unix.Sendto(fd, frame, 0, sa)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
