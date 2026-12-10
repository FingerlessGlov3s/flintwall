//go:build unix

package box

import (
	"os"
	"path/filepath"
	"syscall"
)

// lockAlarms holds a short lock on the alarm file's read-change-write, so two fw-update programs raising
// or clearing alarms at the same moment do not lose each other's change. It waits: the hold is
// one small file write. When the lock can't be had the change goes ahead without it, as before.
func (p Paths) lockAlarms() func() {
	if err := os.MkdirAll(p.Run, 0o700); err != nil {
		return func() {}
	}
	f, err := os.OpenFile(filepath.Join(p.Run, "alarm.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return func() {}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return func() {}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}
