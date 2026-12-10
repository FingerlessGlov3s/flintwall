//go:build linux

package host

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO at etc/passwd must not hold the lookup: the open returns at once and the name is absent.
// The control is a regular file in the same root, found.
func TestImageUsersFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/group"), []byte("web:x:33:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "etc/passwd"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	done := make(chan bool, 1)
	go func() { _, _, ok := imageUsers{r}.User("web"); done <- ok }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a FIFO gave a user")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup waited on a FIFO")
	}
	if gid, ok := (imageUsers{r}).Group("web"); !ok || gid != 33 {
		t.Fatalf("control: group = %d, %v", gid, ok)
	}
}
