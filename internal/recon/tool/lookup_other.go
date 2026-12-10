//go:build !linux

package tool

import "syscall"

func dialControl(string, uint32) func(network, address string, c syscall.RawConn) error { return nil }
