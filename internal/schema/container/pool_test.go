package container

import "testing"

// PoolProblem refuses a place the box itself uses and allows the places a container area belongs.
// Controls: every allowed name is in the same table.
func TestPoolProblem(t *testing.T) {
	for ds, bad := range map[string]bool{
		"zroot/data":                     true,
		"zroot/ROOT":                     true,
		"zroot/ROOT/fw-1.0.0":            true,
		"zroot/data/state":               true,
		"zroot/data/config-fw-1.0.0":     true,
		"zroot/data/addon":               true,
		"zroot/data/container/ct":        true,
		"zroot/data/container/component": true,
		"zroot/data/container/../state":  true,
		"zroot/data/container/./x":       true,
		"zroot/reserved":                 true,
		"zroot/data/containerx":          true,
		"zroot/data/container-ct2/sub":   true,
		"zroot/data/container":           false,
		"zroot/data/container-ct2":       false,
		"tank/containers":                false,
		"tank/data/container":            false,
		"fwctp3/ct":                      false,
		"backup/zroot/data":              false,
	} {
		if got := PoolProblem(ds) != ""; got != bad {
			t.Errorf("%s: refused=%v, want %v (%q)", ds, got, bad, PoolProblem(ds))
		}
	}
}
