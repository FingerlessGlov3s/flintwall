//go:build linux && !flintwall_test

package main

import (
	"testing"

	"flintwall.org/flintwall/internal/update/box"
)

func TestShippedBuildHasNoPathOverride(t *testing.T) {
	p := box.Defaults
	p.Mounts = "/somewhere/else"
	if got := testPaths(p); got != p {
		t.Errorf("the shipped build changed the paths: %+v", got)
	}
	if got := testPaths(box.Defaults); got.Mounts != "/proc/mounts" {
		t.Errorf("mounts are read from %s", got.Mounts)
	}
}
