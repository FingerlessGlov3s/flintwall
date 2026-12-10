package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ctrl-Alt-Del does what /system/console says: ignore runs nothing, and reboot, the default, runs
// the reboot program, which here doesn't exist, so trying it is an error, which is how the test
// tells that it tried.
func TestCtrlAltDel(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-reboot")
	for _, c := range []struct {
		file string
		code int
	}{
		{"CTRL_ALT_DEL=ignore\nSERIAL_TERM=vt100\n", 0},
		{"CTRL_ALT_DEL=reboot\n", 1},
		{"", 1}, // no file: the default
	} {
		file := filepath.Join(dir, "console.env")
		os.Remove(file)
		if c.file != "" {
			os.WriteFile(file, []byte(c.file), 0o644)
		}
		var errb bytes.Buffer
		if got := ctrlAltDel(file, missing, &errb); got != c.code {
			t.Errorf("%q: %d, want %d: %s", c.file, got, c.code, errb.String())
		}
		if c.code == 0 && !strings.Contains(errb.String(), "ignore") {
			t.Errorf("ignored with nothing said: %q", errb.String())
		}
	}
}
