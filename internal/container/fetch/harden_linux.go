//go:build linux

package fetch

import (
	"fmt"
	"os"

	"flintwall.org/flintwall/internal/addon/sandbox"
	"golang.org/x/sys/unix"
)

// Harden is the child's own part of A-2665, called first thing: no new privileges, non-dumpable, and
// the seccomp filter on every thread. Each is fatal if refused, as a child that could not be held
// down is not run. The filter comes last: it refuses the prctl that would make the child dumpable
// again, and (with no_new_privs) can't be lifted.
func Harden() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("dumpable: %w", err)
	}
	if err := sandbox.Install(Profile(uint32(os.Getpid()))); err != nil {
		return err
	}
	return nil
}
