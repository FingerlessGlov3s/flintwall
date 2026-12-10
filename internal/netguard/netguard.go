// Package netguard refuses a connection to the box itself, for the senders that run as the notify user
// (webhooks and alarm mail). The check is made on the address a connection is actually made to, after a
// name is resolved and for each address tried, in either family, so a name that resolves to loopback or to
// one of the box's own addresses is refused as a literal is (A-3600).
package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// Own reports whether ip is the box itself: loopback, the unspecified address (which connects to the
// box), or an address of one of its interfaces. addrs is the box's own addresses; Own with nil asks the
// kernel.
func Own(ip netip.Addr, addrs []netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, a := range addrs {
		if a.Unmap().WithZone("") == ip {
			return true
		}
	}
	return false
}

// interfaceAddrs reads the kernel's list of the box's addresses; a test may replace it.
var interfaceAddrs = net.InterfaceAddrs

// OwnAddrs lists the addresses on the box's interfaces, or why they can't be read. It is the one
// function for the box's own addresses that a guard reads: a guard refuses on its error, as an empty
// list would let a connection to the box itself through (A-4067).
func OwnAddrs() ([]netip.Addr, error) {
	ps, err := OwnPrefixes()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Addr())
	}
	return out, nil
}

// OwnPrefixes lists the box's addresses with their interfaces' prefix lengths, an IPv4-mapped one as
// IPv4, or why they can't be read.
func OwnPrefixes() ([]netip.Prefix, error) {
	as, err := interfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("the box's own addresses can't be read: %w", err)
	}
	var out []netip.Prefix
	for _, a := range as {
		var ip net.IP
		ones, bits := -1, 0
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
			ones, bits = v.Mask.Size()
		case *net.IPAddr:
			ip = v.IP
		}
		x, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		if x.Is4In6() {
			// The kernel's IPv4 address comes in the 16-byte form with a 4-byte mask; a 16-byte mask
			// counts the 96 bits of the mapped prefix too.
			x = x.Unmap()
			if bits == 128 {
				ones = max(ones-96, 0)
			}
		}
		if ones < 0 {
			ones = x.BitLen()
		}
		out = append(out, netip.PrefixFrom(x, ones))
	}
	return out, nil
}

// Check refuses address (host:port, as a dialer gives it to Control) when it is the box's own and local
// is false. An address it can't read is refused, and so is any address while the box's own can't be
// read: it fails closed.
func Check(address string, local bool, addrs func() ([]netip.Addr, error)) error {
	if local {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("refused: %q is not an address the connection can be checked by", address)
	}
	if addrs == nil {
		addrs = OwnAddrs
	}
	own, err := addrs()
	if err != nil {
		return fmt.Errorf("refused: whether %s is this box's own can't be told, and allow-local is off: %w", ap.Addr(), err)
	}
	if Own(ap.Addr(), own) {
		return fmt.Errorf("refused: %s is this box's own address, and allow-local is off", ap.Addr())
	}
	return nil
}

// Control is a net.Dialer's Control: it refuses the connection to the box itself unless allowLocal.
func Control(allowLocal bool) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error { return Check(address, allowLocal, nil) }
}
