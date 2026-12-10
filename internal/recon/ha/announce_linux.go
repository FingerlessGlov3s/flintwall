package ha

import (
	"context"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// AnnounceVIPs is the real AnnounceFunc: raw frames on an AF_PACKET socket, from this box's own
// namespace, for the addresses the interface holds and has finished duplicate detection on.
func AnnounceVIPs(_ context.Context, iface string, addrs []netip.Addr) (int, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, err
	}
	have := kernelAddrs(iface)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	send := func(proto uint16, frame []byte) error {
		return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: ifc.Index, Protocol: proto<<8 | proto>>8})
	}
	var sent int
	var first error
	for _, a := range addrs {
		if flags, ok := have[a.String()]; !ok || flags != "" {
			continue
		}
		var errs [2]error
		if a.Is4() {
			errs[0] = send(0x0806, ARPFrame(ifc.HardwareAddr, a, false))
			errs[1] = send(0x0806, ARPFrame(ifc.HardwareAddr, a, true))
		} else {
			errs[0] = send(0x86dd, NAFrame(ifc.HardwareAddr, a))
		}
		for _, e := range errs {
			if e != nil && first == nil {
				first = e
			}
		}
		if errs[0] == nil {
			sent++
		}
	}
	return sent, first
}
