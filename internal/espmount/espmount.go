// Package espmount is how every program on a running box mounts an EFI system partition: the FAT
// options, and one lock that every mount of an ESP takes first.
//
// The options: Alpine's kernel defaults FAT's iocharset to utf8, which it warns about at KERN_WARNING
// on every mount ("utf8 is not a recommended IO charset for FAT filesystems"), and a boot has no
// warnings (A-122). iso8859-1 is a single-byte charset, so names compare without case as FAT's do;
// every name Flintwall puts on an ESP is ASCII, which it maps one to one. Its module, nls_iso8859_1,
// is in the allowlist's core set (A-1701).
//
// The lock: Linux refuses a second mount of a block device whose filesystem is already mounted with
// the other read-only flag (EBUSY, "Resource busy"). The core's boot-partition check mounts each ESP
// read-only every few minutes, and a command that rewrites one mounts it read-write, so the two
// collided: the console command failed once in three runs of its OS test (A-1702). Each command that
// mounts an ESP holds the lock from its first mount to its last unmount, and a command that finds it
// held waits, up to a bound, saying who holds it if the wait runs out.
package espmount

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// FATOptions go on every mount of an ESP, after the caller's own (ro or rw, nodev, nosuid, noexec).
const FATOptions = "iocharset=iso8859-1"

// Options returns the mount's -o value: the caller's options, then FATOptions.
func Options(own string) string {
	if own == "" {
		return FATOptions
	}
	return own + "," + FATOptions
}

// LockPath is the lock's file. /run is a tmpfs, so a lock never outlives a boot.
const LockPath = "/run/flintwall/esp.lock"

// Wait is how long a command waits for the lock: longer than any one command holds it (a sync of
// two ESPs takes seconds), shorter than the core's one-minute limit on its check.
const Wait = 45 * time.Second

// Lock takes the lock at path, waiting up to wait for another process to let go of it, and returns
// the function that lets go. who names this process in the lock file while it holds it, so a waiter
// that gives up can say what held it.
func Lock(path, who string, wait time.Duration) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the boot partitions' lock: %w", err)
	}
	deadline := time.Now().Add(wait)
	for {
		ok, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("the boot partitions' lock: %w", err)
		}
		if ok {
			break
		}
		if !time.Now().Before(deadline) {
			holder := readHolder(path)
			f.Close()
			return nil, fmt.Errorf("another command has held the boot partitions for over %s (%s): try again when it has finished", wait, holder)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Who holds it, for a waiter's message. Written after the lock is ours, so it's never another's.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+" "+who+"\n"), 0)
	}
	return func() {
		_ = f.Truncate(0)
		unlock(f)
		f.Close()
	}, nil
}

func readHolder(path string) string {
	b, err := os.ReadFile(path)
	s := strings.TrimSpace(string(b))
	if err != nil || s == "" {
		return "it did not say which"
	}
	return "pid " + s
}
