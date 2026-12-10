//go:build !linux

package trigger

import "os/exec"

// asUser has nothing to do off Linux, where the box never runs.
func asUser(*exec.Cmd, uint32, uint32) {}
