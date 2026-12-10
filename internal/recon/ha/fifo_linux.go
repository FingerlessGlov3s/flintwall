package ha

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// ensureFIFO makes the FIFO keepalived writes to, readable and writable by root alone.
func (s *Subsystem) ensureFIFO() error {
	fi, err := os.Lstat(s.FIFO())
	switch {
	case err == nil && fi.Mode()&fs.ModeNamedPipe != 0:
		return nil
	case err == nil:
		if err := os.Remove(s.FIFO()); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(s.o.RunDir, 0o700); err != nil {
		return err
	}
	return syscall.Mkfifo(s.FIFO(), 0o600)
}
