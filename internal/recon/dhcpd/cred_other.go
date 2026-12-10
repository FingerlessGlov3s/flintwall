//go:build !linux

package dhcpd

import "net"

func peerUID(net.Conn) (int, bool) { return 0, false }
