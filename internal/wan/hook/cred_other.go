//go:build !linux

package hook

import "net"

// peerIsRoot can't be read off Linux, which is development only.
func peerIsRoot(net.Conn) bool { return true }
