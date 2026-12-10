package restoremark

import (
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, proc, pid, stat string) {
	t.Helper()
	os.MkdirAll(filepath.Join(proc, pid), 0o755)
	os.WriteFile(filepath.Join(proc, pid, "stat"), []byte(stat), 0o644)
}

// A mark is live while its process, with its start time, is there. Controls: the mark of a live process
// is live; the same pid with another start time (a reused pid), a gone pid and no mark are not.
func TestMarkLiveness(t *testing.T) {
	proc := t.TempDir()
	put(t, proc, "41", "41 (core d) S 1 41 41 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 5000 1 1")
	m := mark(proc, 41)
	if m != "41:5000" {
		t.Fatalf("mark %q", m)
	}
	if !live(proc, m) {
		t.Error("control: the live process's mark is not live")
	}
	put(t, proc, "41", "41 (core d) S 1 41 41 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 9000 1 1")
	if live(proc, m) {
		t.Error("a reused pid is taken for the process")
	}
	for _, bad := range []string{"", "41", "99:1", ":5", "x:y"} {
		if live(proc, bad) {
			t.Errorf("%q is live", bad)
		}
	}
}
