//go:build unix

package login

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// LockWait is how long a helper waits for the state lock before it says so and gives up (A-3831): a
// login that waited for ever behind a holder that was stopped held its SSH connection until sshd's own
// grace time ended it, with no word on why. The holder keeps the lock only for a small file's update,
// so a wait of this length is a stuck holder, not a busy one.
var LockWait = 10 * time.Second

// ErrLockBusy says the state lock stayed held by another process for the whole of LockWait.
var ErrLockBusy = errors.New("the login state is locked by another process")

// chownGroup sets a file's group, leaving its owner: the core and the PAM helper, which
// write these files, run as root, so the owner is root already.
func chownGroup(f *os.File, gid int) error { return f.Chown(-1, gid) }

// fileGroup is a file's group, or -1 if it can't be read.
func fileGroup(path string) int {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// lockDir takes an exclusive lock on a file, so two helpers updating the counters at once
// take turns.
func lockDir(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// Try without blocking and again every few milliseconds until LockWait: a blocking flock has no
	// bound, and a holder that is stopped would keep this helper (and the login behind it) for ever.
	deadline := time.Now().Add(LockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			f.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, fmt.Errorf("%w: %s stayed held for %v, so the login was refused: another login helper or the core may be stopped", ErrLockBusy, path, LockWait)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// privateDir checks a directory is a real one, this process's own, that nobody else can read or
// write: not a link someone left in its place.
func privateDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.IsDir():
		return fmt.Errorf("%s isn't a directory", path)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s isn't this process's own", path)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is open to others, mode %o", path, fi.Mode().Perm())
	}
	return nil
}
