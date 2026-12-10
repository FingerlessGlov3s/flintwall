//go:build linux

package run

import (
	"log/slog"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A real process that prints a 20,000-byte line and then more is not killed by SIGPIPE and its later
// lines are logged, the lab check of the review: its exit status is 0 and its output after
// the long line is in the log. Control: the line before it is logged whole.
// T-ADDON-7 names this test.
func TestAddonProcessSurvivesALongLine(t *testing.T) {
	var out lockedBuf
	log := slog.New(slog.NewTextHandler(&out, nil))
	stdout, stderr := logWriter(log, "demo", "stdout"), logWriter(log, "demo", "stderr")
	cmd := exec.Command("sh", "-c", "echo before; head -c 20000 /dev/zero | tr -c x x; echo; sleep 0.2; echo after; echo after-err >&2; exit 0")
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the addon's process failed (SIGPIPE?): %v", err)
	}
	stdout.Close()
	stderr.Close()
	deadline := time.Now().Add(3 * time.Second)
	for !(strings.Contains(out.String(), "after-err") && strings.Contains(out.String(), "msg=after ")) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	s := out.String()
	for _, want := range []string{"msg=before ", "line cut at 16384 bytes", "msg=after ", "after-err"} {
		if !strings.Contains(s, want) {
			t.Errorf("log lacks %q:\n%.600s", want, s)
		}
	}
}
