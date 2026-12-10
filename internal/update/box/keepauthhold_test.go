package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/login"
)

// T-UPD-KEEPAUTH-8 (A-1940): the boot holds logins, before sshd and the consoles start, when a
// keep-auth file waits for this version or names none it can read; never for another version's file
// or with no file (the controls, which add nothing to the boot). The hold is the helpers' format with
// the core's bound, and a hold already there is kept.
func TestBootHoldsLoginsForKeepAuth(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	src, err := os.ReadFile("../../../image/overlay/usr/libexec/flintwall/common")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "\nKEEPAUTH_HOLD_SECONDS="+strconv.Itoa(login.HoldSeconds)+"\n") {
		t.Fatalf("the boot's bound isn't login.HoldSeconds, %d", login.HoldSeconds)
	}
	d := t.TempDir()
	ka, hold, clock := filepath.Join(d, "keep-auth.json"), filepath.Join(d, "run", "login-hold"), filepath.Join(d, "uptime")
	os.WriteFile(clock, []byte("17.42 30.00\n"), 0o644)
	fn := "KEEPAUTH_HOLD_SECONDS=" + strconv.Itoa(login.HoldSeconds) + "\nfwlog() { echo \"LOG $*\" >&2; }\n" + shellFunc(t, "keepauth_hold")
	run := func() string {
		cmd := exec.Command(sh, "-c", fn+"\nkeepauth_hold \"$1\" \"$2\" 1.0.0 \"$3\"", "sh",
			filepath.ToSlash(ka), filepath.ToSlash(hold), filepath.ToSlash(clock))
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err, stderr.String())
		}
		return stderr.String()
	}
	doc := func(forVersion string) string {
		return "{\n \"format\": 1,\n \"from-version\": \"1.1.0\",\n \"for-version\": \"" + forVersion + "\",\n \"for-be\": \"fw-x\"\n}\n"
	}
	held := func() login.Hold {
		return login.ReadHold(hold, func() (float64, error) { return 17.42, nil })
	}

	// No file: no hold, nothing said.
	if log := run(); log != "" || held().State != login.NotHeld {
		t.Fatalf("no file: %q %+v", log, held())
	}
	// Another version's: no hold.
	os.WriteFile(ka, []byte(doc("0.9.0")), 0o600)
	if log := run(); log != "" || held().State != login.NotHeld {
		t.Fatalf("another version's file: %q %+v", log, held())
	}
	// This version's: held, 120 s from the boot clock's whole second, said.
	os.WriteFile(ka, []byte(doc("1.0.0")), 0o600)
	if log := run(); !strings.Contains(log, "held") {
		t.Fatalf("this version's file, the log: %q", log)
	}
	if h := held(); h.State != login.Held || h.Until != float64(17+login.HoldSeconds) || h.SetBy != "boot" || h.Bad != "" {
		t.Fatalf("this version's file: %+v", h)
	}
	if fi, err := os.Stat(hold); err == nil && fi.Mode().Perm()&0o044 != 0o044 && filepath.Separator == '/' {
		t.Fatalf("the helpers' user can't read it: %v", fi.Mode())
	}
	// A hold there already is kept as it is.
	os.WriteFile(hold, []byte("until=99\nset-by=boot\n"), 0o644)
	run()
	if h := held(); h.Until != 99 {
		t.Fatalf("a hold already there was replaced: %+v", h)
	}
	// A file whose version can't be read: held, the core decides it.
	os.Remove(hold)
	os.WriteFile(ka, []byte("{garbled"), 0o600)
	run()
	if h := held(); h.State != login.Held {
		t.Fatalf("an unreadable file: %+v", h)
	}
}
