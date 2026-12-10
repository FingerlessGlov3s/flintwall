//go:build !linux

package dns

// KernelNeighbours has no table to read off Linux.
func KernelNeighbours() []Neigh { return nil }
