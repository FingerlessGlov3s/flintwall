package box

import (
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/preflight"
)

// The new image's `flintwalld preflight` that crashes, or is stopped at the deadline, and
// printed no `daemon` line, left an empty list with no error: the install went on with no daemon checks
// and nothing said they did not run. An image with no such command (a usage error) is still tolerated.
func TestDaemonChecksNotRunAreSaid(t *testing.T) {
	timeout := errors.New("chroot /x/flintwalld preflight did not finish within 5m0s and was stopped: ")
	cases := []struct {
		name    string
		out     string
		err     error
		checks  int
		failed  int
		notRun  bool
		notRunS string
	}{
		{name: "two ok (positive control)", out: "daemon unbound ok\ndaemon chrony ok\n", checks: 2},
		{name: "one fails, the command exits non-zero", out: "daemon unbound ok\ndaemon sshd fail bad key\n", err: errors.New("exit status 1"), checks: 2, failed: 1},
		{name: "an image without the command", out: "flintwalld: unknown command \"preflight\"\n", err: errors.New("exit status 2"), checks: 0},
		{name: "a crash with no daemon line", out: "panic: runtime error\n", err: errors.New("exit status 2"), notRun: true, notRunS: "exit status 2"},
		{name: "a stop at the deadline", out: "", err: timeout, notRun: true, notRunS: "did not finish"},
		// A-2069: every image with the command prints a line a daemon, so silence is not "nothing to
		// check", and only the older image's own usage error is.
		{name: "ran, printed no verdict", out: "", err: nil, notRun: true, notRunS: "no verdict"},
		{name: "another unknown command", out: "flintwalld: unknown command \"--scratch\"\n", err: errors.New("exit status 2"), notRun: true, notRunS: "exit status 2"},
		{name: "a line that is not a verdict", out: "daemon unbound maybe\n", err: errors.New("exit status 1"), notRun: true, notRunS: "exit status 1"},
	}
	for _, c := range cases {
		got := parseDaemonChecks(c.out, c.err)
		if len(got) != c.checks+b2i(c.notRun) {
			t.Errorf("%s: %d entries %+v", c.name, len(got), got)
			continue
		}
		var failed int
		for _, d := range got {
			if !d.OK && d.NotRun == "" {
				failed++
			}
		}
		if failed != c.failed {
			t.Errorf("%s: %d failed, want %d", c.name, failed, c.failed)
		}
		if c.notRun {
			rows := preflight.DaemonRows(got)
			if len(rows) != 1 || rows[0].Status != preflight.Warn || !strings.Contains(rows[0].Value, c.notRunS) || rows[0].Ack != "" {
				t.Errorf("%s: rows %+v", c.name, rows)
			}
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
