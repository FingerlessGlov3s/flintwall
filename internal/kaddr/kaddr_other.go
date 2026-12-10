//go:build !linux

package kaddr

import "flintwall.org/flintwall/internal/schema/liveaddr"

// ReadAll needs Linux: there is no kernel table to read here.
func ReadAll() (map[string][]liveaddr.KernelAddr, error) { return map[string][]liveaddr.KernelAddr{}, nil }

// Read needs Linux.
func Read(string) []liveaddr.KernelAddr { return nil }
