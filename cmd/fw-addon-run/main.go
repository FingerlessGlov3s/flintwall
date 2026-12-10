//go:build linux

// Command fw-addon-run is an addon's init: the supervisor starts it as root in the addon's
// namespaces and cgroup, with the sandbox's spec on stdin. It builds the root, drops every
// privilege, applies Landlock and seccomp, and starts the addon, or refuses to.
package main

import (
	"os"

	"flintwall.org/flintwall/internal/addon/sandbox"
)

func main() { os.Exit(sandbox.Run()) }
