package run

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/addon/sandbox"
)

// writeCgroup writes an addon's limits into its cgroup cg. Memory, pids and cpu are mandatory: a
// file that can't be written refuses the start. The io weight goes where the kernel offers it
// (sandbox.IOWeightFile), and when it can't be applied as asked the start goes on with the warning
// returned, which the addon's status shows and the log has.
func writeCgroup(cg string, l sandbox.Limits) (warning string, err error) {
	files := sandbox.CgroupFiles(l)
	for _, f := range sandbox.CgroupOrder(files) {
		if err := os.WriteFile(filepath.Join(cg, f), []byte(files[f]), 0o644); err != nil {
			return "", fmt.Errorf("cgroup %s: %w", f, err)
		}
	}
	has := func(f string) bool { _, err := os.Stat(filepath.Join(cg, f)); return err == nil }
	f, v, warning := sandbox.IOWeightFile(l, has)
	if f != "" {
		if err := os.WriteFile(filepath.Join(cg, f), []byte(v), 0o644); err != nil {
			// The file is there and refused the value: say so, and go on, as above.
			warning = fmt.Sprintf("io-weight isn't enforced: cgroup %s: %v", f, err)
		}
	}
	return warning, nil
}

// clearCgroup kills whatever is left in an addon's cgroup before a start, and waits up to wait for
// it to go: a process left by an earlier run of the core (one that crashed, or was stopped before
// the sandbox's parent-death signal was set) would otherwise run beside the new one, sharing its
// pids and memory limits (the lab: a second probe, and the first failing to make threads). It
// returns how many were there. If they don't go, the start is refused.
func clearCgroup(cg string, wait time.Duration) (int, error) {
	procs := func() []string {
		b, _ := os.ReadFile(filepath.Join(cg, "cgroup.procs"))
		return strings.Fields(string(b))
	}
	left := procs()
	if len(left) == 0 {
		return 0, nil
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0o644); err != nil {
		return len(left), fmt.Errorf("killing what an earlier run left in its cgroup: %w", err)
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if len(procs()) == 0 {
			return len(left), nil
		}
	}
	return len(left), fmt.Errorf("processes left in its cgroup by an earlier run didn't go: %s", strings.Join(procs(), " "))
}
