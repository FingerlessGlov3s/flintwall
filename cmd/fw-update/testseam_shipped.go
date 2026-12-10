//go:build linux && !flintwall_test

package main

import "flintwall.org/flintwall/internal/update/box"

// testPaths is the shipped build's: the box's own paths, as they are.
func testPaths(p box.Paths) box.Paths { return p }
