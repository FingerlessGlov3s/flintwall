//go:build !linux

package ha

import (
	"os"
	"path/filepath"
)

// ensureFIFO makes a plain file where Linux would have a FIFO, so the subsystem's logic runs in
// unit tests on any OS. keepalived runs only on Linux.
func (s *Subsystem) ensureFIFO() error {
	if err := os.MkdirAll(s.o.RunDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(s.FIFO()); err == nil {
		return nil
	}
	return os.WriteFile(filepath.Clean(s.FIFO()), nil, 0o600)
}
