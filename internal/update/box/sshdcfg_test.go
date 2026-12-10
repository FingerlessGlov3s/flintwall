package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shellFunc is a function from the boot's common library, by name.
func shellFunc(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile("../../../image/overlay/usr/libexec/flintwall/common")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, name+"() {")
	if i < 0 {
		t.Fatalf("no %s in common", name)
	}
	j := strings.Index(s[i:], "\n}\n")
	return s[i : i+j+3]
}

// Round 10: after a rollback to 1.0.0, whose sshd is OpenSSH 10.2, the state dataset held 1.1.0's
// config with 10.3's invaliduser, and sshd didn't start, so the box was out of reach. sshd_cfgfile
// picks what this version's sshd takes. The fake sshd refuses invaliduser, as 10.2 does.
func TestSSHDConfigAfterARollback(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	d := t.TempDir()
	sshd := filepath.Join(d, "sshd.pam")
	fake := "#!/bin/sh\n# OpenSSH 10.2: no invaliduser.\nf=$3\nif grep -q invaliduser \"$f\"; then echo \"$f line 13: unsupported PerSourcePenalties keyword invaliduser:5s\" >&2; exit 255; fi\necho usepam yes\n"
	if err := os.WriteFile(sshd, []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	core, own := filepath.Join(d, "sshd_config"), filepath.Join(d, "image_sshd_config")
	newer := "UsePAM yes\nPerSourcePenalties crash:90s invaliduser:5s\n"
	older := "UsePAM yes\nPerSourcePenalties crash:90s\n"
	_ = os.WriteFile(own, []byte("UsePAM yes\n"), 0o644)
	fn := "fwlog() { echo \"LOG $*\" >&2; }\n" + shellFunc(t, "sshd_cfgfile")
	run := func() (string, string) {
		cmd := exec.Command(sh, "-c", fn+"\nsshd_cfgfile \"$1\" 1.0.0 \"$2\" \"$3\"", "sh",
			filepath.ToSlash(core), filepath.ToSlash(own), filepath.ToSlash(sshd))
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out)), stderr.String()
	}
	// The control: this version's own config is used as it is, with nothing said.
	_ = os.WriteFile(core, []byte(older), 0o644)
	if got, log := run(); got != filepath.ToSlash(core) || log != "" {
		t.Errorf("its own config: %q %q", got, log)
	}
	// A newer version's config, and this version's copy: the copy.
	_ = os.WriteFile(core, []byte(newer), 0o644)
	_ = os.WriteFile(core+".fw-1.0.0", []byte(older), 0o644)
	if got, log := run(); got != filepath.ToSlash(core)+".fw-1.0.0" || !strings.Contains(log, "invaliduser") {
		t.Errorf("after a rollback, with a copy: %q %q", got, log)
	}
	// No copy that this sshd takes: the image's own.
	_ = os.WriteFile(core+".fw-1.0.0", []byte(newer), 0o644)
	if got, log := run(); got != filepath.ToSlash(own) || !strings.Contains(log, "image's own") {
		t.Errorf("no copy it takes: %q %q", got, log)
	}
	_ = os.Remove(core + ".fw-1.0.0")
	if got, _ := run(); got != filepath.ToSlash(own) {
		t.Errorf("no copy at all: %q", got)
	}
	// No core config yet: the image's own, with nothing said.
	_ = os.Remove(core)
	if got, log := run(); got != filepath.ToSlash(own) || log != "" {
		t.Errorf("a fresh box: %q %q", got, log)
	}
}
