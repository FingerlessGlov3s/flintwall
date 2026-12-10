package sshd

import "net/netip"

// KernelPrefixes is KernelAddrs with each address's prefix length, for the box CA (A-1956).
func KernelPrefixes(name string) []netip.Prefix { return kernelPrefixes(name) }

// KernelAddrs is an interface's addresses now: global ones, an IPv6 one only once duplicate address
// detection is done, never a link-local one. The web service follows an interface's name the same way.
func KernelAddrs(name string) []netip.Addr { return kernelAddrs(name) }

// KernelLinkLocal is an interface's link-local addresses now, once duplicate address detection is done,
// without a zone. The web service's Host check accepts them (A-5470).
func KernelLinkLocal(name string) []netip.Addr { return kernelLinkLocal(name) }

// CanBind says whether the box can bind an address now: it is on an interface, not tentative and not
// link-local, or ip-nonlocal-bind is on for its family.
func CanBind(a netip.Addr) bool { return canBind(a) }
