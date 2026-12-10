//go:build !linux

package netdev

import "errors"

// FlushBird needs Linux.
func FlushBird() (int, error) { return 0, errors.New("routes are Linux only") }

// FlushBirdTables is Linux only.
func FlushBirdTables([]uint32) (int, error) { return 0, errors.New("routes are Linux only") }
