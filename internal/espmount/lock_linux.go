//go:build linux

package espmount

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes an exclusive flock without waiting. A lock is the open file's, so it goes when the
// process does, however it ends.
func tryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func unlock(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
