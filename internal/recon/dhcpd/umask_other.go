//go:build !linux

package dhcpd

// setUmask does nothing off Linux, which has no unix umask to set; the Chmod after Listen still applies.
func setUmask(m int) int { return m }
