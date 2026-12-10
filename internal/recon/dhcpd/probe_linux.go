//go:build linux

package dhcpd

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// probeTimeout is how long a router address gets to answer neighbour discovery: the kernel sends
// three solicitations a second apart before it gives up.
const probeTimeout = 5 * time.Second

// ProbeRouter asks whether the host at a link-local address on an interface still answers
// neighbour discovery (IPv6 only; DHCPv4 has no delegation). A neighbour entry that exists is put in
// the probe state, so the kernel sends solicitations to it and the answer is fresh, not the cache's;
// with none, a datagram to the address makes the kernel resolve it. The answer is read from the
// kernel's neighbour table: reachable is a host that answered, failed or no entry by the end is one that
// did not (A-1357).
func ProbeRouter(router, iface string) (bool, error) {
	a, err := netip.ParseAddr(router)
	if err != nil || !a.Is6() {
		return false, fmt.Errorf("%q is not an IPv6 address", router)
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false, err
	}
	ip := net.IP(a.AsSlice())
	idx := link.Attrs().Index
	state := func() (int, bool) {
		ns, err := netlink.NeighList(idx, netlink.FAMILY_V6)
		if err != nil {
			return 0, false
		}
		for _, n := range ns {
			if n.IP.Equal(ip) {
				return n.State, true
			}
		}
		return 0, false
	}
	var mac net.HardwareAddr
	if ns, err := netlink.NeighList(idx, netlink.FAMILY_V6); err == nil {
		for _, n := range ns {
			if n.IP.Equal(ip) && len(n.HardwareAddr) > 0 {
				mac = n.HardwareAddr
			}
		}
	}
	if len(mac) > 0 && !bytes.Equal(mac, make([]byte, len(mac))) {
		if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: idx, Family: netlink.FAMILY_V6, State: unix.NUD_PROBE, IP: ip, HardwareAddr: mac}); err != nil {
			return false, err
		}
	} else {
		c, err := net.Dial("udp6", fmt.Sprintf("[%s%%%s]:9", a.String(), iface))
		if err != nil {
			return false, err
		}
		c.Write([]byte{0})
		c.Close()
	}
	deadline := time.Now().Add(probeTimeout)
	for time.Now().Before(deadline) {
		st, ok := state()
		switch {
		case ok && st&unix.NUD_REACHABLE != 0:
			return true, nil
		case ok && st&unix.NUD_FAILED != 0:
			return false, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false, nil
}
