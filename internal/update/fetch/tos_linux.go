//go:build linux

package fetch

import "syscall"

// cs1 is the Class Selector 1 code point (DSCP 8) in the top six bits of the TOS / traffic class byte.
const cs1 = 0x20

// MarkCS1 is a dialer Control that sets the download's sockets to DSCP CS1, the scavenger class, so a
// QoS policy can keep a release download from crowding out other traffic: IP_TOS on IPv4 sockets and
// IPV6_TCLASS on IPv6 ones. An unprivileged socket may set both. A failure to set it is returned: the
// download does not go on unmarked, since a rule that sends the class to a slow queue is the reason
// anyone asks for it.
func MarkCS1(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		switch network {
		case "tcp6", "udp6":
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, cs1)
		default:
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, cs1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}
