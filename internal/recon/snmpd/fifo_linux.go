//go:build linux

package snmpd

import (
	"os"
	"syscall"
)

// makePipe opens the FIFO at path, readable by root alone, for reading and writing. A FIFO that is
// already there, ours and mode 0600, is kept: a running snmpd holds it open from its start and writes
// to that one, so a new FIFO at the path would leave its lines and refusal count going to a pipe no one
// reads. Anything else at the path is removed and a FIFO made.
func makePipe(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if ok && fi.Mode()&os.ModeNamedPipe != 0 && fi.Mode().Perm() == 0o600 && st.Uid == uint32(os.Geteuid()) {
			return os.OpenFile(path, os.O_RDWR, 0)
		}
		os.Remove(path)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDWR, 0)
}
