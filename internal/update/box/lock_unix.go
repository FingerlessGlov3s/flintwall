//go:build unix

package box

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Lock takes the lock that serialises fw-update's state-changing commands (install, arm, cancel,
// keep, revert, boot-report, retain, and the be commands that change a boot environment). It is a
// flock on a file in the run directory, so the kernel drops it if the holder dies. A second
// holder is refused at once with E-UPDATE-BUSY rather than made to wait: an install that is still
// extracting must not have its half-made boot environment cleaned up by another one.
func (u *Updater) Lock() (release func(), err error) {
	if err := os.MkdirAll(u.P.Run, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(u.P.Run, "fw-update.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("E-UPDATE-BUSY: another fw-update is changing the boot environments or the trial; wait for it to finish")
		}
		return nil, fmt.Errorf("the fw-update lock: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
