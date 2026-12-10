package nettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// coreFiles lists what a crash left in dir.
func coreFiles(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "core.*"))
	return m
}

// TestNoCoreDump is T-SECRET-1's core dump half (11-security): the daemon holds secrets in memory,
// so a crash must leave no core, however the host is set to dump. The host's core pattern and the
// test's own limit are set so that a crash would dump, and restored after. The control: an
// ordinary process, crashed the same way under the same settings, does leave one, so a missing
// core means the daemon prevented it and not that the host cannot dump.
func TestNoCoreDump(t *testing.T) {
	const pattern = "/proc/sys/kernel/core_pattern"
	old, err := os.ReadFile(pattern)
	if err != nil {
		prereq(t, "no core_pattern to set: %v", err)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	if err := os.WriteFile(pattern, []byte(filepath.Join(dir, "core.%e.%p")), 0o644); err != nil {
		prereq(t, "can't set core_pattern: %v", err)
	}
	t.Cleanup(func() { os.WriteFile(pattern, old, 0o644) })
	var lim, was syscall.Rlimit
	syscall.Getrlimit(syscall.RLIMIT_CORE, &was)
	lim = syscall.Rlimit{Cur: was.Max, Max: was.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_CORE, &was) })

	// The control first: sh, killed with SIGSEGV, under these settings.
	ctl := exec.Command("sh", "-c", "kill -SEGV $$")
	ctl.Run()
	eventually(t, 10*time.Second, "the control process leaves a core", func() bool { return len(coreFiles(dir)) > 0 })
	for _, f := range coreFiles(dir) {
		os.Remove(f)
	}

	b := newBox(t, "core")
	b.Env = []string{"GOTRACEBACK=crash"} // Go's own way of asking for a core
	b.Start()
	secret := randB64(32)
	x := b.Begin()
	x.Add("/system/certificate/dns-update", obj{"name": "planted", "server": "192.0.2.53", "zone": "example.test", "tsig-key-name": "fw-key", "tsig-secret": secret})
	x.Commit()
	// Every surface the API has gives the secret back to no one.
	for _, p := range []string{"/rest/system/certificate/dns-update", "/rest/export", "/rest/history", "/rest/status"} {
		if code, data := b.do("GET", p, "", nil); code >= 500 || strings.Contains(string(data), secret) {
			t.Errorf("GET %s: %d, or it has the secret", p, code)
		}
	}
	pid := b.cmd.Process.Pid
	if err := syscall.Kill(pid, syscall.SIGABRT); err != nil {
		t.Fatal(err)
	}
	b.cmd.Wait()
	b.cmd = nil
	time.Sleep(2 * time.Second) // a core, if there is one, is written as the process dies
	if got := coreFiles(dir); len(got) > 0 {
		t.Errorf("the daemon left a core after SIGABRT: %v", got)
	}
	if !strings.Contains(b.Log(), "goroutine") {
		t.Errorf("control: the daemon didn't crash the way the control did (no Go trace in its log): %.300s", b.Log())
	}
	if b.onDisk(secret) || strings.Contains(b.Log(), secret) {
		t.Error("the secret is on disk in the clear, or in the log")
	}
}
