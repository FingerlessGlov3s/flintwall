//go:build linux

package tool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A FIFO left at the note's name does not hold the write for ever, and the note is a regular file
// after it. The first write is the positive control.
func TestNoteWriteReplacesAFifo(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.note")
	if err := writeFileNoFollow(p, []byte("one"), -1); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Fatalf("control: %q", b)
	}
	os.Remove(p)
	if err := unix.Mkfifo(p, 0o600); err != nil {
		t.Skip("no fifo here:", err)
	}
	done := make(chan error, 1)
	go func() { done <- writeFileNoFollow(p, []byte("two"), -1) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write hung on a FIFO at the note's name")
	}
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("the note after the write: %v %v", st, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatalf("the note: %q", b)
	}
}
