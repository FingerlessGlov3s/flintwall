//go:build unix

package logging

import (
	"os"
	"syscall"
)

// dirOwner is who the kept config is given to: the owner of its directory, read without following
// a link there. Only root can give a file away, and only root needs to: elsewhere, -1.
func dirOwner(dir string) (int, int, error) {
	if os.Geteuid() != 0 {
		return -1, -1, nil
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return -1, -1, err
	}
	if !st.IsDir() {
		return -1, -1, &os.PathError{Op: "open", Path: dir, Err: syscall.ENOTDIR}
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1, nil
	}
	return int(sys.Uid), int(sys.Gid), nil
}
