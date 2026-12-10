package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The boot scripts' own logic, run with the image's sh against the functions in common and the
// run-core script. Fixes to the boot scripts. They skip where there is no sh.

func commonFuncs(t *testing.T, names ...string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("fwlog() { echo \"$*\" >>\"$FWLOG\"; }\n")
	for _, n := range names {
		b.WriteString(shellFunc(t, n))
	}
	return b.String()
}

func runSh(t *testing.T, script string, env []string, args ...string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	cmd := exec.Command(sh, append([]string{"-c", script, "sh"}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// A service's log goes to /run when /var/log can't be written, so supervise-daemon, which
// opens it before the service runs, doesn't end the start. The control: a writable directory is used.
func TestServiceLogFallsBackWhenTheLogDirectoryIsNotThere(t *testing.T) {
	d := t.TempDir()
	good, alt := filepath.ToSlash(filepath.Join(d, "var-log")), filepath.ToSlash(filepath.Join(d, "run"))
	os.MkdirAll(good, 0o755)
	fn := commonFuncs(t, "service_log")
	got, err := runSh(t, fn+"\nservice_log flintwalld.log \"$1\" \"$2\"", []string{"FWLOG=" + filepath.ToSlash(filepath.Join(d, "log"))}, good, alt)
	if err != nil || got != good+"/flintwalld.log" {
		t.Fatalf("a writable directory: %q %v", got, err)
	}
	got, err = runSh(t, fn+"\nservice_log flintwalld.log \"$1\" \"$2\"", []string{"FWLOG=" + filepath.ToSlash(filepath.Join(d, "log"))}, good+"-missing", alt)
	if err != nil || got != alt+"/flintwalld.log" {
		t.Fatalf("a directory that can't be written to: %q %v", got, err)
	}
	if fi, err := os.Stat(alt); err != nil || !fi.IsDir() {
		t.Errorf("the fallback directory was not made: %v", err)
	}
}

// The two services use it, so a start never opens a log under /var/log without asking. The scripts
// are read, as OpenRC can't run here.
func TestTheServicesChooseTheirLogInStartPre(t *testing.T) {
	for _, c := range []struct{ file, call string }{
		{"flintwalld", "output_log=$(service_log flintwalld.log)"},
		{"flintwall-logd", "logfile=$(service_log flintwall-logd.log)"},
	} {
		b, err := os.ReadFile("../../../image/overlay/etc/init.d/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i := strings.Index(s, "start_pre() {")
		if i < 0 || !strings.Contains(s[i:], c.call) {
			t.Errorf("%s: start_pre doesn't choose its log with service_log", c.file)
		}
	}
}

// Module loading is left open only for exactly no, read as the core reads the file; any
// other value seals, and one that is neither yes nor no is reported as other. The expected values are
// the policy's, not the function's: only "no" opens.
func TestModuleLockOpensOnlyForExactlyNo(t *testing.T) {
	d := t.TempDir()
	fn := commonFuncs(t, "module_lock_value")
	cr := "\r"
	for _, c := range []struct{ name, file, want string }{
		{"no", "MODULE_LOCK=no\n", "no"},
		{"no with a carriage return, as the core trims it", "MODULE_LOCK=no" + cr + "\n", "no"},
		{"no, indented", "  MODULE_LOCK=no  \n", "no"},
		{"the last one wins, no", "MODULE_LOCK=yes\nMODULE_LOCK=no\n", "no"},
		{"the last one wins, yes", "MODULE_LOCK=no\nMODULE_LOCK=yes\n", "yes"},
		{"yes", "MODULE_LOCK=yes\n", "yes"},
		{"not set", "PRELOAD_MODULES=in-use\n", "yes"},
		{"empty", "MODULE_LOCK=\n", "other"},
		{"a word", "MODULE_LOCK=maybe\n", "other"},
		{"capitals", "MODULE_LOCK=NO\n", "other"},
		{"quoted", "MODULE_LOCK=\"no\"\n", "other"},
		{"no and more", "MODULE_LOCK=no yes\n", "other"},
		{"another key's value", "XMODULE_LOCK=no\n", "yes"},
	} {
		f := filepath.ToSlash(filepath.Join(d, "boot.conf"))
		os.WriteFile(f, []byte(c.file), 0o644)
		got, err := runSh(t, fn+"\nmodule_lock_value \"$1\"", []string{"FWLOG=" + filepath.ToSlash(filepath.Join(d, "log"))}, f)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, want %q (%v)", c.name, got, c.want, err)
		}
	}
	got, _ := runSh(t, fn+"\nmodule_lock_value \"$1\"", []string{"FWLOG=" + filepath.ToSlash(filepath.Join(d, "log"))}, filepath.ToSlash(filepath.Join(d, "none")))
	if got != "yes" {
		t.Errorf("no file: %q", got)
	}
}

// And fw-seal asks that function, instead of reading the file itself.
func TestFwSealUsesTheOneParseRule(t *testing.T) {
	b, err := os.ReadFile("../../../image/overlay/etc/init.d/fw-seal")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "module_lock_value") || strings.Contains(s, "sed -n 's/^MODULE_LOCK=") {
		t.Errorf("fw-seal parses boot.conf itself:\n%s", s)
	}
}

// A sysctl file that fails to apply is said, and the two links protections are read back.
func TestProtectedLinksAreReadBack(t *testing.T) {
	d := t.TempDir()
	fn := commonFuncs(t, "protected_links_off")
	dir := filepath.ToSlash(d)
	env := []string{"FWLOG=" + filepath.ToSlash(filepath.Join(d, "log"))}
	os.WriteFile(filepath.Join(d, "protected_hardlinks"), []byte("1\n"), 0o644)
	os.WriteFile(filepath.Join(d, "protected_symlinks"), []byte("1\n"), 0o644)
	if got, _ := runSh(t, fn+"\nprotected_links_off \"$1\"", env, dir); got != "" {
		t.Errorf("both on: %q", got)
	}
	os.WriteFile(filepath.Join(d, "protected_symlinks"), []byte("0\n"), 0o644)
	if got, _ := runSh(t, fn+"\nprotected_links_off \"$1\"", env, dir); got != "fs.protected_symlinks" {
		t.Errorf("symlinks off: %q", got)
	}
	os.Remove(filepath.Join(d, "protected_hardlinks"))
	got, _ := runSh(t, fn+"\nprotected_links_off \"$1\"", env, dir)
	if got != "fs.protected_hardlinks\nfs.protected_symlinks" && got != "fs.protected_hardlinks\r\nfs.protected_symlinks" {
		t.Errorf("hardlinks missing: %q", got)
	}
	b, err := os.ReadFile("../../../image/overlay/etc/init.d/fw-early")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "sysctl -q -p /etc/sysctl.d/10-flintwall.conf ||") || !strings.Contains(s, "protected_links_off") {
		t.Error("fw-early doesn't check the sysctl result and read the two values back")
	}
}

// An SSH host key left empty or cut short is replaced and said; a good one is kept. Uses the
// machine's own ssh-keygen.
func TestADamagedSSHHostKeyIsReplaced(t *testing.T) {
	kg, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	d := t.TempDir()
	logf := filepath.ToSlash(filepath.Join(d, "log"))
	fn := commonFuncs(t, "ssh_host_key_ensure")
	env := []string{"FWLOG=" + logf}
	ensure := func(key string) {
		t.Helper()
		if out, err := runSh(t, fn+"\nssh_host_key_ensure \"$1\" \"$2\"", env, filepath.ToSlash(key), filepath.ToSlash(kg)); err != nil {
			t.Fatal(out, err)
		}
	}
	valid := func(key string) bool { return exec.Command(kg, "-y", "-f", key).Run() == nil }
	alarms := func() int {
		b, _ := os.ReadFile(filepath.Join(d, "log"))
		return strings.Count(string(b), "ALARM")
	}

	// no key: made, nothing alarming
	key := filepath.Join(d, "a", "key")
	os.MkdirAll(filepath.Dir(key), 0o755)
	ensure(key)
	if !valid(key) || alarms() != 0 {
		t.Fatalf("a first boot: valid=%v alarms=%d", valid(key), alarms())
	}
	// a good key is kept as it is (control)
	before, _ := os.ReadFile(key)
	ensure(key)
	after, _ := os.ReadFile(key)
	if string(before) != string(after) || alarms() != 0 {
		t.Fatalf("a good key was replaced or alarmed on: %d", alarms())
	}
	// cut short by a power cut, and empty
	for name, damage := range map[string]func(){
		"cut short": func() { os.WriteFile(key, before[:len(before)/2], 0o600) },
		"empty":     func() { os.WriteFile(key, nil, 0o600) },
	} {
		damage()
		if valid(key) {
			t.Fatalf("%s: the test's damage left a loadable key", name)
		}
		n := alarms()
		ensure(key)
		if !valid(key) {
			t.Errorf("%s: no loadable key after", name)
		}
		if alarms() != n+1 {
			t.Errorf("%s: the new key and the changed fingerprint were not said", name)
		}
		if m, _ := filepath.Glob(key + ".damaged-*"); len(m) == 0 {
			t.Errorf("%s: the damaged key was not kept aside", name)
		}
	}
}

// The core's designed restarts are run again inside run-core, said as information, and never
// reach the supervisor. The controls: a core that ends with no note is said as an alarm, once; and
// restarts that go on and on are not by design, so the eleventh in a row ends it as any exit does.
func TestRunCoreRestartsTheCoreByDesign(t *testing.T) {
	d := t.TempDir()
	slash := filepath.ToSlash
	logf, marker, runs := slash(filepath.Join(d, "log")), slash(filepath.Join(d, "note")), filepath.Join(d, "runs")
	// A stand-in common, with the two functions run-core uses.
	stub := filepath.Join(d, "common")
	os.WriteFile(stub, []byte("fwlog() { echo \"$*\" >>\""+logf+"\"; }\nservice_log() { echo \""+slash(filepath.Join(d, "core.log"))+"\"; }\n"), 0o644)
	os.WriteFile(filepath.Join(d, "core.log"), []byte("last words\n"), 0o644)
	// The stand-in core: counts its runs; with NOTE_UNTIL=n it leaves a note on its first n runs.
	core := filepath.Join(d, "core")
	os.WriteFile(core, []byte("#!/bin/sh\necho x >>\""+slash(runs)+"\"\nn=$(wc -l <\""+slash(runs)+"\")\nif [ \"$n\" -le \"${NOTE_UNTIL:-0}\" ]; then echo 'objects changed' >\""+marker+"\"; fi\nexit ${CORE_RC:-0}\n"), 0o755)
	script, err := filepath.Abs("../../../image/overlay/usr/libexec/flintwall/run-core")
	if err != nil {
		t.Fatal(err)
	}
	run := func(noteUntil, rc string) (int, string) {
		os.Remove(runs)
		os.Remove(logf)
		_, err := runSh(t, "sh \"$1\"", []string{"FW_COMMON=" + slash(stub), "FW_CORE_BIN=" + slash(core), "FW_CORE_MARKER=" + marker, "NOTE_UNTIL=" + noteUntil, "CORE_RC=" + rc}, slash(script))
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		b, _ := os.ReadFile(runs)
		l, _ := os.ReadFile(logf)
		return code*1000 + strings.Count(string(b), "x"), string(l)
	}
	// two designed restarts, then an end with no note
	n, log := run("2", "0")
	if n != 3 || strings.Count(log, "restarted itself") != 2 || strings.Count(log, "ALARM") != 1 {
		t.Errorf("two designed restarts: runs %d, log:\n%s", n, log)
	}
	if strings.Contains(strings.ReplaceAll(log, "ALARM: the core stopped", ""), "ALARM") {
		t.Errorf("a designed restart was said as an alarm:\n%s", log)
	}
	// control: no note, one run and one alarm
	n, log = run("0", "0")
	if n != 1 || strings.Count(log, "restarted itself") != 0 || strings.Count(log, "ALARM: the core stopped, exit 0") != 1 {
		t.Errorf("no note: runs %d, log:\n%s", n, log)
	}
	// control: a note with a failing exit is a failure, not a restart by design
	n, log = run("1", "3")
	if n != 3001 || strings.Count(log, "restarted itself") != 0 || !strings.Contains(log, "exit 3") {
		t.Errorf("a failure with a note: %d, log:\n%s", n, log)
	}
	// restarts that never stop are not by design: ten are run again, the eleventh ends it
	n, log = run("1000", "0")
	if n != 11 || strings.Count(log, "restarted itself") != 10 || strings.Count(log, "ALARM: the core stopped") != 1 {
		t.Errorf("endless restarts: runs %d, log:\n%s", n, log)
	}
}

// The core leaves the note run-core reads, and the image tells it where.
func TestTheCoreIsToldWhereToLeaveItsRestartNote(t *testing.T) {
	b, err := os.ReadFile("../../../image/overlay/etc/init.d/flintwalld")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "--restart-note=/run/flintwall/core-restart") {
		t.Error("flintwalld's service doesn't pass --restart-note")
	}
	r, err := os.ReadFile("../../../image/overlay/usr/libexec/flintwall/run-core")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r), "/run/flintwall/core-restart") {
		t.Error("run-core reads another note")
	}
}

// Run-core counts the window that bounds the core's own restarts in seconds since boot, not by the
// wall clock. The date here runs backwards, as after a clock set back: restarts five minutes apart by the
// uptime are not one burst, so thirteen runs go on (twelve restarts); the control is restarts one second apart
// by the uptime, which are, and the eleventh ends it, with the same date.
func TestRunCoreWindowIsNotTheWallClock(t *testing.T) {
	d := t.TempDir()
	slash := filepath.ToSlash
	logf, marker, runs, up := slash(filepath.Join(d, "log")), slash(filepath.Join(d, "note")), filepath.Join(d, "runs"), slash(filepath.Join(d, "uptime"))
	stub := filepath.Join(d, "common")
	os.WriteFile(stub, []byte("fwlog() { echo \"$*\" >>\""+logf+"\"; }\nservice_log() { echo \""+slash(filepath.Join(d, "core.log"))+"\"; }\n"), 0o644)
	os.WriteFile(filepath.Join(d, "core.log"), []byte("last words\n"), 0o644)
	// The core: counts its runs, moves the uptime by STEP seconds a run, and leaves a note for twelve runs.
	core := filepath.Join(d, "core")
	os.WriteFile(core, []byte("#!/bin/sh\necho x >>\""+slash(runs)+"\"\nn=$(wc -l <\""+slash(runs)+"\")\necho \"$((n * STEP)).00 0.00\" >\""+up+"\"\nif [ \"$n\" -le 12 ]; then echo 'objects changed' >\""+marker+"\"; fi\nexit 0\n"), 0o755)
	// A date that goes backwards on every call.
	bin := filepath.Join(d, "bin")
	os.MkdirAll(bin, 0o755)
	cnt := slash(filepath.Join(d, "datecalls"))
	os.WriteFile(filepath.Join(bin, "date"), []byte("#!/bin/sh\necho x >>\""+cnt+"\"\nn=$(wc -l <\""+cnt+"\")\necho $((2000000000 - n * 3600))\n"), 0o755)
	script, err := filepath.Abs("../../../image/overlay/usr/libexec/flintwall/run-core")
	if err != nil {
		t.Fatal(err)
	}
	run := func(step string) int {
		os.Remove(runs)
		os.Remove(logf)
		os.Remove(cnt)
		os.WriteFile(filepath.Join(d, "uptime"), []byte("0.00 0.00\n"), 0o644)
		runSh(t, "sh \"$1\"", []string{"FW_COMMON=" + slash(stub), "FW_CORE_BIN=" + slash(core), "FW_CORE_MARKER=" + marker, "FW_UPTIME=" + up, "STEP=" + step,
			"PATH=" + slash(bin) + string(os.PathListSeparator) + os.Getenv("PATH")}, slash(script))
		b, _ := os.ReadFile(runs)
		return strings.Count(string(b), "x")
	}
	if n := run("1"); n != 11 {
		t.Errorf("control: restarts a second apart by the uptime made %d runs, want 11", n)
	}
	if n := run("300"); n != 13 {
		t.Errorf("restarts five minutes apart by the uptime made %d runs, want 13", n)
	}
}
