package main

import (
	"fmt"
	"os"
	"strings"

	"flintwall.org/flintwall/internal/nfgen"
)

// coreStateFiles are what the core-state script reads besides the kernel's tables and the core itself.
var coreStateFiles = []string{"/run/flintwall/bootstrap-failed", "/run/flintwall/management-port-missing", "/run/flintwall/api.sock"}

// coreStateKey is what the core-state script's answer depends on while the core runs (A-4606): the kernel's
// ruleset generation (its tables, the bootstrap's, and the failsafe state, which loads a table of its own) and
// each file it reads, by size and time. With no generation there is no key, and the answer is kept for the
// status TTL only.
func coreStateKey() string {
	gen, err := nfgen.Generation()
	if err != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "gen=%d", gen)
	for _, f := range coreStateFiles {
		if fi, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, " %s=%d,%d", f, fi.Size(), fi.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&b, " %s=none", f)
		}
	}
	return b.String()
}
