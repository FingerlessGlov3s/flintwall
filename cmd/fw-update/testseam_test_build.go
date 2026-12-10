//go:build linux && flintwall_test

package main

import (
	"os"

	"flintwall.org/flintwall/internal/update/box"
)

// testPaths is only in a test build: a lab VM that is not a ZFS root box says which dataset "/" is by a file
// of /proc/mounts's shape, so the real updater runs against a pool the test made. Nothing that ships has it.
const testMountsFile = "/var/lib/flintwall/test-mounts"

func testPaths(p box.Paths) box.Paths {
	if _, err := os.Stat(testMountsFile); err == nil {
		p.Mounts = testMountsFile
	}
	return p
}
