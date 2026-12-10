//go:build linux

package fw

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A database path that is a FIFO with no writer is refused, and doesn't hold the open for
// ever, which held the firewall's pass, and with it every commit and the boot apply. The controls: a
// regular file passes the check, and a directory and a device are refused as the FIFO is.
func TestADatabaseFifoIsRefusedNotWaitedOn(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "country.mmdb")
	if err := os.WriteFile(reg, []byte("not really a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	within := func(f func()) bool {
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
			return true
		case <-time.After(3 * time.Second):
			return false
		}
	}
	for name, path := range map[string]string{"a FIFO": fifo, "a directory": dir, "a device": "/dev/zero"} {
		var err error
		if !within(func() { err = checkDatabaseFile(path) }) {
			t.Errorf("%s: the check waited", name)
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		var m []byte
		if !within(func() { m, _, err = mapDatabase(path) }) || err == nil || m != nil {
			t.Errorf("%s: mapDatabase waited or accepted it: %v", name, err)
		}
		if !within(func() { _, err = readDatabaseFile(path) }) || err == nil {
			t.Errorf("%s: readDatabaseFile waited or accepted it: %v", name, err)
		}
	}
	if err := checkDatabaseFile(reg); err != nil {
		t.Errorf("a regular file, the control: %v", err)
	}
	if b, err := readDatabaseFile(reg); err != nil || len(b) != len("not really a database") {
		t.Errorf("a regular file read: %d bytes, %v", len(b), err)
	}
}
