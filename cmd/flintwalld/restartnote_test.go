package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The core leaves the note run-core reads before it ends itself on purpose. The control: with
// no file named it writes nothing, and one it can't write is said, not fatal.
func TestTheCoreLeavesARestartNote(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	old := *restartNote
	defer func() { *restartNote = old }()

	d := t.TempDir()
	*restartNote = ""
	noteRestart(log)
	if m, _ := filepath.Glob(filepath.Join(d, "*")); len(m) != 0 {
		t.Fatalf("control: wrote with no file named: %v", m)
	}
	*restartNote = filepath.Join(d, "core-restart")
	noteRestart(log)
	b, err := os.ReadFile(*restartNote)
	if err != nil || !strings.Contains(string(b), "objects changed") {
		t.Fatalf("no note: %q %v", b, err)
	}
	*restartNote = filepath.Join(d, "no-such-dir", "note")
	noteRestart(log) // said in the log, no panic
}
