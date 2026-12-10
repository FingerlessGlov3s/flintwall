//go:build linux

// Package kaddr reads the addresses interfaces have in the kernel. The firewall's view of the box and
// the DNS resolver's address-alias read them through here, so both answer what the kernel has, a SLAAC
// address included (A-3733).
package kaddr

import (
	"errors"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/linkread"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

// ReadAll is every interface's addresses, by interface name. An interrupted dump is read again, and a
// read that fails is an error, not an empty answer.
func ReadAll() (map[string][]liveaddr.KernelAddr, error) {
	out := map[string][]liveaddr.KernelAddr{}
	links, err := linkread.Retry(netlink.LinkList)
	if err != nil {
		return out, err
	}
	byIndex := map[int]string{}
	for _, l := range links {
		byIndex[l.Attrs().Index] = l.Attrs().Name
	}
	addrs, err := linkread.Retry(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return out, err
	}
	for _, ad := range addrs {
		if ka, ok := convert(ad); ok {
			name := byIndex[ad.LinkIndex]
			out[name] = append(out[name], ka)
		}
	}
	return out, nil
}

func convert(ad netlink.Addr) (liveaddr.KernelAddr, bool) {
	ip, ok := netip.AddrFromSlice(ad.IP)
	if !ok || !held(ad.Flags) {
		return liveaddr.KernelAddr{}, false
	}
	ip = ip.Unmap()
	ones, _ := ad.Mask.Size()
	return liveaddr.KernelAddr{Addr: ip, Bits: ones, Deprecated: ad.Flags&unix.IFA_F_DEPRECATED != 0, Global: ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()}, true
}

// Read is one interface's addresses. An interface that isn't there has none. A read that fails answers
// what the last good read of it did (see kept), so a record that follows an interface's address is not
// emptied by one failed look.
func Read(iface string) []liveaddr.KernelAddr { return kept(iface, readOne) }

func readOne(iface string) ([]liveaddr.KernelAddr, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			return nil, nil // an interface that isn't there has no addresses
		}
		return nil, err
	}
	addrs, err := linkread.Retry(func() ([]netlink.Addr, error) { return netlink.AddrList(l, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, err
	}
	var out []liveaddr.KernelAddr
	for _, ad := range addrs {
		if ka, ok := convert(ad); ok {
			out = append(out, ka)
		}
	}
	return out, nil
}
