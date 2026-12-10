package box

import (
	"bufio"
	"strings"

	"flintwall.org/flintwall/internal/update/preflight"
)

// The most daemon lines kept, and the most of each line's output: the new image's own command cuts
// its lines shorter, so these only bound an image that does not.
const maxDaemonChecks, maxDaemonOutput = 64, 2048

// parseDaemonChecks reads what the new image's `flintwalld preflight` printed: `daemon <name> ok|fail
// <output>` lines. A command that failed, was stopped, or ended without a verdict printed no such
// line and did not run the checks, and that is said with one entry. The one exception is
// an image older than the command, which exits with the usage error for the unknown command
// `preflight` and has nothing to check (A-2069: every image that has the command prints a line for
// each daemon it checks, so no other silence is taken for "nothing to check").
func parseDaemonChecks(out string, runErr error) []preflight.DaemonCheck {
	var checks []preflight.DaemonCheck
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() && len(checks) < maxDaemonChecks {
		// daemon <name> ok|fail <output>
		f := strings.SplitN(sc.Text(), " ", 4)
		if len(f) >= 3 && f[0] == "daemon" && (f[2] == "ok" || f[2] == "fail") {
			d := preflight.DaemonCheck{Name: f[1], OK: f[2] == "ok"}
			if len(f) == 4 {
				d.Output = f[3]
				if len(d.Output) > maxDaemonOutput {
					d.Output = d.Output[:maxDaemonOutput] + "..."
				}
			}
			checks = append(checks, d)
		}
	}
	if len(checks) > 0 {
		return checks
	}
	if runErr != nil && olderImage(out) {
		return nil
	}
	why := "it printed no verdict"
	if runErr != nil {
		why = runErr.Error()
	}
	if t := strings.TrimSpace(out); t != "" && !strings.Contains(why, t) {
		if len(t) > maxDaemonOutput {
			t = t[:maxDaemonOutput] + "..."
		}
		why += ": " + t
	}
	return []preflight.DaemonCheck{{Name: "checks", NotRun: why}}
}

// olderImage is the usage error of a flintwalld that has no preflight command.
func olderImage(out string) bool {
	return strings.Contains(out, `flintwalld: unknown command "preflight"`)
}
