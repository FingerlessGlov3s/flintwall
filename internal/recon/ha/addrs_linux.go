package ha

import (
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// kernelAddrs reads an interface's addresses from the kernel, with the flags status shows:
// tentative and dadfailed. The kernel's truth, not the last event.
func kernelAddrs(iface string) map[string]string {
	out := map[string]string{}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return out
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var flags []string
		if a.Flags&unix.IFA_F_TENTATIVE != 0 {
			flags = append(flags, "tentative")
		}
		if a.Flags&unix.IFA_F_DADFAILED != 0 {
			flags = append(flags, "dadfailed")
		}
		out[a.IP.String()] = strings.Join(flags, ", ")
	}
	return out
}

// kernelMAC is an interface's hardware address, or empty when it isn't there.
func kernelMAC(iface string) string {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return ""
	}
	return link.Attrs().HardwareAddr.String()
}

// tentativeAddr says whether the machine holds the address and it is still tentative: an IPv6 address
// is not bindable until duplicate address detection ends. Not held, or not IPv6, reads false.
func tentativeAddr(ip string) bool {
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_V6)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.IP.String() == ip {
			return a.Flags&unix.IFA_F_TENTATIVE != 0
		}
	}
	return false
}
