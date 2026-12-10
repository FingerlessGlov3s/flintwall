package disk

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// fw-platform says why it refused on its standard error, and the core ran it with exec's Output, which keeps
// standard error inside the *exec.ExitError: an action refused before fw-platform printed anything came back
// as "exit status 1" and nothing else (A-3150). The error carries what fw-platform wrote on both.
func TestFWPlatformRefusalCarriesItsReason(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	run := func(script string) error {
		_, err := exec.CommandContext(context.Background(), "sh", "-c", script).Output()
		return err
	}
	// Nothing on stdout, the reason on stderr: the case the lab hit.
	err := run("echo 'fw-platform: /dev/sdc isn'\"'\"'t in the pool' >&2; exit 1")
	if got := outOrErr(nil, err); !strings.Contains(got, "isn't in the pool") {
		t.Errorf("the refusal's reason is lost: %q", got)
	}
	// A log on stdout and the reason on stderr: both.
	out := []byte("  $ zpool detach zroot /dev/sda2\ncannot detach /dev/sda2: no valid replicas\n")
	err = run("echo 'fw-platform: zpool: exit status 1' >&2; exit 1")
	if got := outOrErr(out, err); !strings.Contains(got, "no valid replicas") || !strings.Contains(got, "fw-platform: zpool") {
		t.Errorf("stdout and stderr not both kept: %q", got)
	}
	// Control: a failure with nothing on either is still said, by the error itself.
	err = run("exit 3")
	if got := outOrErr(nil, err); got != "exit status 3" {
		t.Errorf("a silent failure: %q", got)
	}
	// lastLine, which esp-status, sync-esp and the zpool calls use: the reason on stderr is the line said.
	err = run("echo progress; echo 'cannot set property: permission denied' >&2; exit 1")
	if got := lastLine([]byte("progress\n"), err); got != "cannot set property: permission denied" {
		t.Errorf("lastLine lost stderr: %q", got)
	}
	// Controls: with nothing on stderr it is stdout's last line, and with nothing at all the error.
	err = run("exit 1")
	if got := lastLine([]byte("a\nb\n"), err); got != "b" {
		t.Errorf("lastLine of stdout: %q", got)
	}
	if got := lastLine(nil, err); got != "exit status 1" {
		t.Errorf("lastLine of nothing: %q", got)
	}
}
