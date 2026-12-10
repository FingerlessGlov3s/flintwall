//go:build linux

package box

import (
	"os"

	"golang.org/x/sys/unix"
)

// openNoFollow opens a path for reading without following a link at its last part, and without
// waiting on a FIFO, which openPrivate then refuses as not a regular file.
func openNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// privateFile is an O_TMPFILE in dir: an inode with no name in any directory, mode 0600, which
// only this process holds and which goes when it's closed. Nothing can open it by a path, so
// nothing can swap it. A filesystem without O_TMPFILE is refused rather than given a named file.
func privateFile(dir string) (*private, error) {
	fd, err := unix.Open(dir, unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open O_TMPFILE", Path: dir, Err: err}
	}
	f := os.NewFile(uintptr(fd), dir+"/(fw-update's own copy)")
	return &private{File: f}, nil
}
