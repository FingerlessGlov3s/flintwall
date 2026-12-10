//go:build linux

package dns

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO with no writer is refused at once, not waited on.
func TestReadBundleFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readBundle(p); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO is refused")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the read waited on a FIFO")
	}
}
