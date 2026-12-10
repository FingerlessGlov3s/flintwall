//go:build linux

package box

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The release path is opened once, never through a link, and a FIFO is refused at once rather
// than waited on (the review's S-1 and S-7). The control is the same file opened directly.
func TestReleasePathMustBeARegularFile(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 2)
	if _, f, err := r.u.Verify(path); err != nil {
		t.Fatalf("control: %v", err)
	} else {
		f.Close()
	}
	link := filepath.Join(r.dir, "link.fwi")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.u.Verify(link); err == nil || !strings.Contains(err.Error(), "E-UPDATE-FORMAT") {
		t.Errorf("a link: %v", err)
	}
	fifo := filepath.Join(r.dir, "fifo.fwi")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := r.u.Verify(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "isn't a regular file") {
			t.Errorf("a FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO hung Verify")
	}
}

// The copy has no name anywhere: nothing in the staging directory, and its /proc link says deleted
// or anonymous, so no path reaches it to change it.
func TestPrivateCopyHasNoName(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 2)
	before, _ := os.ReadDir(r.u.P.Staging)
	_, f, err := r.u.Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	during, _ := os.ReadDir(r.u.P.Staging)
	if len(during) != len(before) {
		t.Errorf("the copy shows in staging: %d entries, %d before", len(during), len(before))
	}
	p := f.(*private)
	target, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(p.Fd())))
	if !strings.Contains(target, "(deleted)") && !strings.HasPrefix(target, "/memfd:") {
		t.Errorf("the copy is reachable as %q", target)
	}
	st, _ := p.Stat()
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
}

// Without a terminal, as the core, a script or /system/shell command= runs it, the console is
// never asked: refused at once.
func TestConsoleNeedsATerminal(t *testing.T) {
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	c := &LinuxConsole{In: in, Out: os.Stderr, Consoles: "/proc/consoles", Dev: t.TempDir(), Timeout: time.Second}
	if _, err := c.Confirm("install of 1.0.4"); err == nil || !strings.Contains(err.Error(), "isn't a terminal") {
		t.Errorf("%v", err)
	}
}
