//go:build !linux

package proc

// UDPSockets needs Linux's socket tables.
func UDPSockets(map[int]bool) []string { return []string{} }
