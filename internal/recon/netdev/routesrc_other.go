//go:build !linux

package netdev

import "net/netip"

// RouteSource needs Linux.
func RouteSource(netip.Addr) netip.Addr { return netip.Addr{} }
