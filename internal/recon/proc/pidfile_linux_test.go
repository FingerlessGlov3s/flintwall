//go:build linux

package proc

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A daemon's pid file is in the daemon's own directory. A FIFO or a link there doesn't hold or
// fool the core, which reads it as root.
func TestPIDFileIsReadSafely(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "d.pid")
	self := os.Getpid()
	comm, _ := os.ReadFile("/proc/self/comm")
	d := Daemon{Comm: string(trim(comm)), PIDFile: pf}
	// Positive control: an honest pid file names this process.
	os.WriteFile(pf, []byte(strconv.Itoa(self)+"\n"), 0o644)
	if d.PID() != self {
		t.Fatalf("positive control: PID() = %d, want %d", d.PID(), self)
	}
	os.Remove(pf)
	if err := unix.Mkfifo(pf, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- d.PID() }()
	select {
	case got := <-done:
		if got != 0 {
			t.Errorf("a FIFO pid file gave pid %d", got)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("PID() waited on a FIFO at the pid file's name")
	}
	// A link to a file naming this process is not followed.
	os.Remove(pf)
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte(strconv.Itoa(self)), 0o644)
	os.Symlink(other, pf)
	if got := d.PID(); got != 0 {
		t.Errorf("a pid file that is a link gave pid %d", got)
	}
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
