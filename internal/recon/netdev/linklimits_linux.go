package netdev

// LinkMTUs is an interface's MTU now and the most the kernel takes for it (IFLA_MAX_MTU, 0 for no
// maximum), for a lease's option 26. ok is false while there is no such interface or the
// links cannot be read. It reads only when a DHCP client with use-peer-mtu has a lease.
func (k *Kernel) LinkMTUs(iface string) (mtu, max int, ok bool) {
	links, err := readLinks()
	if err != nil {
		return 0, 0, false
	}
	l, found := links[iface]
	if !found {
		return 0, 0, false
	}
	max = l.MaxMTU
	if l.Kind == "bond" {
		// A bond reports the Ethernet maximum and writes an MTU to each member.
		for _, m := range links {
			if m.Master == iface && m.MaxMTU > 0 && (max == 0 || m.MaxMTU < max) {
				max = m.MaxMTU
			}
		}
	}
	return l.MTU, max, true
}
