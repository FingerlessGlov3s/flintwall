//go:build linux

package ppp

import (
	"os"

	"golang.org/x/sys/unix"
)

// trimLog gives back the part of pppd's log that has been read, the first off bytes. pppd appends
// to the file, so cutting it to nothing loses whatever it wrote since the last read, which can be
// the auth-failed or interface line that drives the session's state. A hole punched over
// the read part frees its space and leaves every later byte where it is, so nothing is lost and
// the reader's position stays true. A file system without it keeps the file whole and unread
// bytes safe: it is cut only when it holds exactly what was read.
func trimLog(path string, off int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	err = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, off)
	if err == unix.EOPNOTSUPP || err == unix.ENOSYS {
		return trimWhole(f, off)
	}
	return err
}
