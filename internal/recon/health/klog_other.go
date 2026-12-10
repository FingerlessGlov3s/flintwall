//go:build !linux

package health

// readKernelLog has no kernel log to read off Linux.
func readKernelLog() string { return "" }
