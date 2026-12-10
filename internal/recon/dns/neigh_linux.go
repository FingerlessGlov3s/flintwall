//go:build linux

package dns

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// KernelNeighbours reads the IPv6 neighbour table of every interface, with the interface's name and
// how long ago the kernel last confirmed each entry (NDA_CACHEINFO, in USER_HZ ticks of 10 ms).
func KernelNeighbours() []Neigh {
	list, err := netlink.NeighList(0, unix.AF_INET6)
	if err != nil {
		return nil
	}
	names := map[int]string{}
	var out []Neigh
	for _, e := range list {
		a, ok := netip.AddrFromSlice(e.IP)
		if !ok || len(e.HardwareAddr) == 0 {
			continue
		}
		name, ok := names[e.LinkIndex]
		if !ok {
			if ifc, err := net.InterfaceByIndex(e.LinkIndex); err == nil {
				name = ifc.Name
			}
			names[e.LinkIndex] = name
		}
		out = append(out, Neigh{Addr: a.Unmap(), MAC: strings.ToLower(e.HardwareAddr.String()), State: e.State, Iface: name,
			ConfirmedAgo: time.Duration(e.Confirmed) * 10 * time.Millisecond})
	}
	return out
}
