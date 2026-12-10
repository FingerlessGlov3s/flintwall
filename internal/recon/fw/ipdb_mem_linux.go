//go:build linux

package fw

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// mapDatabase reads a database file into memory of its own (an anonymous mapping, populated) and
// locks it there (mlock), so a lookup at record time never waits on the disk or on memory pressure
// (A-759). The file is not mapped: an operator who copies a new file over the old one in place
// truncates it, and a mapping of it would fault the next lookup and end the core. Locking
// can be refused, by RLIMIT_MEMLOCK without CAP_IPC_LOCK: the memory is still read in, and lockErr
// says why it isn't locked, which status shows.
func mapDatabase(path string) (mem []byte, lockErr, err error) {
	f, fi, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	size := fi.Size()
	if size <= 0 || size > maxDatabaseBytes {
		return nil, nil, fmt.Errorf("%d bytes isn't a database's size", size)
	}
	mem, err = unix.Mmap(-1, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE|unix.MAP_POPULATE)
	if err != nil {
		return nil, nil, err
	}
	// Read to the size it had when it was measured. A file that is shorter now, or being copied over,
	// is not a database: the open that follows refuses it, and the old data stays.
	if _, err := io.ReadFull(f, mem); err != nil {
		_ = unix.Munmap(mem)
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if err := unix.Mprotect(mem, unix.PROT_READ); err != nil {
		_ = unix.Munmap(mem)
		return nil, nil, err
	}
	if err := unix.Mlock(mem); err != nil {
		lockErr = err
	}
	return mem, lockErr, nil
}

// unmapDatabase releases what mapDatabase made, once nothing can be reading it.
func unmapDatabase(mem []byte) {
	if mem != nil {
		_ = unix.Munmap(mem)
	}
}

// openRegular opens a database file that must be a regular file. The open doesn't wait: a FIFO with no
// writer, which an ordinary open holds for ever, opens at once and is refused by its type, as is a
// device or a directory. A link is followed, as the path is the operator's.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s isn't a regular file", path)
	}
	return f, fi, nil
}

// checkDatabaseFile refuses what isn't a regular file, without waiting on it.
func checkDatabaseFile(path string) error {
	f, _, err := openRegular(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// readDatabaseFile reads a whole database file, a regular file of the size a database has.
func readDatabaseFile(path string) ([]byte, error) {
	f, fi, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi.Size() <= 0 || fi.Size() > maxDatabaseBytes {
		return nil, fmt.Errorf("%d bytes isn't a database's size", fi.Size())
	}
	return io.ReadAll(io.LimitReader(f, maxDatabaseBytes+1))
}
