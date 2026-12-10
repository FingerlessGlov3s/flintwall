package usb

import (
	"os"

	"golang.org/x/sys/unix"
)

// openNoFollow opens a path for reading without following a link at its last part, and without waiting on a
// FIFO or a device: the volume is a stranger's, and what Lstat saw is not what a later open by name must get.
func openNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
