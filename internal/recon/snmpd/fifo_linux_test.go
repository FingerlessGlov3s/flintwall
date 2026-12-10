//go:build linux

package snmpd

import (
	"os"
	"strings"
	"testing"
)

// A core restarted while snmpd runs reads the FIFO snmpd already holds open, not a new one.
func TestRestartedCoreReadsTheFIFOSnmpdHolds(t *testing.T) {
	dir := t.TempDir()
	first := New(Options{Dir: t.TempDir(), RunDir: dir})
	if err := first.openPipe(); err != nil {
		t.Fatal(err)
	}
	// snmpd opens the FIFO once, at its start, and keeps the descriptor.
	w, err := os.OpenFile(first.pipePath(), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// The core dies: its reader goes, the FIFO stays where it is.
	first.pipe.f.Close()
	second := New(Options{Dir: t.TempDir(), RunDir: dir})
	if err := second.openPipe(); err != nil {
		t.Fatal(err)
	}
	defer second.closePipe()
	if _, err := w.WriteString("snmpd: a line from the running daemon\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the restarted core to read snmpd's line", func() bool {
		second.track.mu.Lock()
		defer second.track.mu.Unlock()
		return strings.Contains(strings.Join(second.track.ring, "|"), "a line from the running daemon")
	})
}

// Control: what is at the path and isn't our FIFO is replaced, so a plain file or a loose mode
// doesn't stand in for the pipe.
func TestPipePathWithSomethingElseIsReplaced(t *testing.T) {
	for name, prep := range map[string]func(p string){
		"a plain file": func(p string) { os.WriteFile(p, []byte("x"), 0o600) },
		"a loose FIFO": func(p string) {
			f, _ := makePipe(p)
			f.Close()
			os.Chmod(p, 0o666)
		},
	} {
		dir := t.TempDir()
		s := New(Options{Dir: t.TempDir(), RunDir: dir})
		prep(s.pipePath())
		if err := s.openPipe(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fi, err := os.Lstat(s.pipePath())
		if err != nil || fi.Mode()&os.ModeNamedPipe == 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
		s.closePipe()
	}
}
