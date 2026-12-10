//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// F-7: the socket is created with its final mode, whatever the umask, so there is no window. The
// umask is set to 0 (the worst case) and the mode read before the later chmod could run: listenUnixMode
// is the creation alone. Control: the process's umask is put back.
func TestSocketIsCreatedWithItsFinalMode(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	sock := filepath.Join(os.TempDir(), "fwsock-"+filepath.Base(t.TempDir()))
	defer os.Remove(sock)
	l, err := listenUnixMode(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o660 {
		t.Errorf("created with mode %o, want 660", got)
	}
	if now := syscall.Umask(0); now != 0 {
		t.Errorf("the umask was left at %o", now)
	}
}
