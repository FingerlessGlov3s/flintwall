package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A login shell's history never goes to a fixed name in the shared /tmp. It goes under a
// home the user owns, or nowhere.
func TestLoginShellHistoryIsNotInTmp(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	script, err := filepath.Abs("../../../image/overlay/etc/profile.d/flintwall.sh")
	if err != nil {
		t.Fatal(err)
	}
	histfile := func(home string) string {
		cmd := exec.Command(sh, "-c", ". \"$1\" >/dev/null 2>&1; printf %s \"$HISTFILE\"", "sh", filepath.ToSlash(script))
		cmd.Env = append(os.Environ(), "HOME="+home, "HISTFILE=")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	own := t.TempDir()
	if got := histfile(filepath.ToSlash(own)); !strings.HasSuffix(got, "/.shell_history") || !strings.Contains(got, filepath.Base(own)) {
		t.Errorf("a home of the user's own: HISTFILE %q", got)
	}
	for name, home := range map[string]string{
		"a home that is not there": filepath.ToSlash(filepath.Join(own, "nope")),
		"no home":                  "",
	} {
		if got := histfile(home); got != "/dev/null" {
			t.Errorf("%s: HISTFILE %q, want /dev/null", name, got)
		}
	}
	// A directory others can write to, such as /tmp, is not a home to keep history in.
	if runtime.GOOS != "windows" {
		shared := t.TempDir()
		if err := os.Chmod(shared, 0o1777); err != nil {
			t.Fatal(err)
		}
		if got := histfile(shared); got != "/dev/null" {
			t.Errorf("a shared directory as home: HISTFILE %q, want /dev/null", got)
		}
	}
}
