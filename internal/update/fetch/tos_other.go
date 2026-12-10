//go:build !linux

package fetch

import "syscall"

// MarkCS1 does nothing off Linux: the box is Linux, and this builds so the rest can be tested elsewhere.
func MarkCS1(network, address string, c syscall.RawConn) error { return nil }
