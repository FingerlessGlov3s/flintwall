//go:build linux

package netattach

import (
	"os"
	"path/filepath"
	"strings"
)

// Sweep removes the network and user namespace files in NSDir and UserNSDir that are named for a
// container the manager does not hold (keep says whether it holds one), when nothing is bound on them
// (NETRUN-1). A manager killed without its teardown leaves them, a core killed and a container removed
// from the config meanwhile leaves one nothing will ever attach again, and they pile up for ever: a
// reboot clears /run, a crash does not. Files for a container the manager holds are left to its own
// attachment, which removes them before it makes the namespace. A name with something bound on it is
// left and reported: it may be a live namespace, and what didn't change is not disturbed. Anything not
// named fw-<id>, or not a plain file, is not ours and is left.
func Sweep(keep func(id string) bool) (Swept, error) {
	var out Swept
	bound := boundPaths()
	var firstErr error
	for _, dir := range []string{NSDir, UserNSDir} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue // no directory: nothing was ever bound there
		}
		for _, e := range ents {
			id, ok := idOfName(e.Name())
			if !ok || keep(id) || !e.Type().IsRegular() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if bound[p] {
				out.Bound = append(out.Bound, p)
				continue
			}
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			out.Removed = append(out.Removed, p)
		}
	}
	return out, firstErr
}

// boundPaths are the mount points this process sees, from the kernel.
func boundPaths() map[string]bool {
	m := map[string]bool{}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 {
			m[f[4]] = true
		}
	}
	return m
}
