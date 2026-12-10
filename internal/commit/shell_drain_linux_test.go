//go:build linux

package commit_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What a shell prints just before it exits can still be read from its terminal after it has
// exited, until the relay says it is done. Control: reading at once gets it too.
func TestShellLastOutputSurvivesTheShellEnding(t *testing.T) {
	stand := filepath.Join(t.TempDir(), "sh")
	if err := os.WriteFile(stand, []byte("#!/bin/sh\nprintf 'LAST WORDS\n'\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, late := range []bool{false, true} {
		b := shellBox(t, stand)
		a := b.Session("alice")
		sh, err := b.Engine.OpenShell(a, 24, 80, "vt100")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-sh.Proc.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the stand-in shell never ended")
		}
		if late {
			// A relay that is slow to read: the engine's own clean-up has had its chance by now.
			time.Sleep(300 * time.Millisecond)
		}
		sh.Proc.PTY.SetReadDeadline(time.Now().Add(3 * time.Second))
		out, _ := io.ReadAll(sh.Proc.PTY)
		sh.Drained()
		if !strings.Contains(string(out), "LAST WORDS") {
			t.Errorf("late=%v: the shell's last output was lost: %q", late, out)
		}
	}
}
