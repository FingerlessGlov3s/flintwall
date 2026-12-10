package repotest

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// INT-PHASE-PASS: the real-box install phase must tell a new system from the old one coming back after the installer refused
// the answer file. The first user answers on both, so that is no evidence. The classifier (install-state.sh) reads what
// the box says: the installer's own log, the boot, the pool and Flintwall's files. Each case has its opposite.
func TestRealBoxInstallPhaseTellsRefusalFromSuccess(t *testing.T) {
	sh := buildSh(t)
	lib, err := filepath.Abs(filepath.Join("..", "os", "realbox", "install-state.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const old, before = "1111111111", "boot-old"
	cases := []struct {
		name, line, pool string
		seen             string
		want             string
		denied           string
	}{
		{"no answer yet", "", old, "0", "waiting", "0"},
		{"the installer is up", "installer", old, "0", "installer", "0"},
		{"still the old boot", "os boot-old " + old + " conf", old, "0", "waiting", "0"},
		{"the old system back after the installer ran: refused", "os boot-new " + old + " conf", old, "1", "refused", "0"},
		{"control: the new system, another pool", "os boot-new 2222222222 conf", old, "1", "new", "0"},
		{"the new system with no installer seen (it was quick)", "os boot-new 2222222222 conf", old, "0", "new", "0"},
		{"the old system back, installer never seen: not yet called (it may still be booting)", "os boot-new " + old + " conf", old, "0", "waiting", "0"},
		{"the old system had no pool, and is back with no Flintwall files: refused", "os boot-new - -", "", "1", "refused", "0"},
		{"the old system had no pool, the new one has Flintwall files", "os boot-new 2222222222 conf", "", "1", "new", "0"},
		{"a pool but no Flintwall files, installer seen: refused", "os boot-new " + old + " -", old, "1", "refused", "0"},
		{"something else", "garbage", old, "1", "unknown", "0"},
		// A-5580: a fresh install refuses root until the first user turns it on. A refusal is its own state, never "new"
		// by itself (the pool decides once root is on); its control is a silent box, which stays waiting.
		{"root refused, installer seen: root is off on a fresh system", "", old, "1", "root-off", "1"},
		{"root refused, installer not seen", "", old, "0", "root-off", "1"},
		{"control: no answer and no refusal stays waiting", "", old, "1", "waiting", "0"},
		{"an answer wins over a refusal: the old system back is still refused", "os boot-new " + old + " conf", old, "1", "refused", "1"},
		{"an answer wins over a refusal: another pool is new", "os boot-new 2222222222 conf", old, "1", "new", "1"},
	}
	for _, c := range cases {
		cmd := exec.Command(sh, "-c", `. "$1"; install_state "$2" "$3" "$4" "$5" "$6"`, "sh", lib, c.line, before, c.pool, c.seen, c.denied)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", c.name, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
