//go:build linux

package dhcpd

import "syscall"

func setUmask(m int) int { return syscall.Umask(m) }
