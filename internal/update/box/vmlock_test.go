package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The OS tests' VM lock (test/os/vmlock.sh), run the way run-all.sh runs a test: bash -c "cd <work>;
// sh tests/NN.sh 2>&1 | tee <log>", with the test starting a background child that outlives it, as
// serial.py does. Round 14 refused test 16 twice, the first lock naming the test itself as holder.
func TestVMLock(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	src, err := filepath.Abs("../../../test/os/vmlock.sh")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	w := filepath.ToSlash(work)
	_ = os.MkdirAll(filepath.Join(work, "tests"), 0o755)
	data, _ := os.ReadFile(src)
	_ = os.WriteFile(filepath.Join(work, "vmlock.sh"), data, 0o644)
	// A test: takes the lock, sources it again as a nested script would, starts a long background
	// child, and says what it got.
	test := `. ./vmlock.sh
vm_lock "$PWD" 902 || { echo REFUSED; exit 1; }
sh -c '. ./vmlock.sh; vm_lock "$PWD" 902 && echo NESTED-OK || echo NESTED-REFUSED'
(sleep 30 >/dev/null 2>&1 &)
echo GOT
[ -n "$HOLD" ] && sleep "$HOLD"
exit 0
`
	_ = os.WriteFile(filepath.Join(work, "tests", "16-alpine.sh"), []byte(test), 0o644)
	run := func(env ...string) string {
		cmd := exec.Command(sh, "-c", "cd "+w+"; sh tests/16-alpine.sh 2>&1 | tee "+w+"/log")
		cmd.Env = append(append(os.Environ(), "FW_VM_LOCK_OWNER="), env...)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	out := run()
	if !strings.Contains(out, "GOT") || !strings.Contains(out, "NESTED-OK") {
		t.Fatalf("first run: %q", out)
	}
	if _, err := os.Stat(filepath.Join(work, "vm-902.lock.d")); !os.IsNotExist(err) {
		t.Error("the lock outlived the run that took it")
	}
	// The second run gets it, though the first run's background child is still running.
	if out := run(); !strings.Contains(out, "GOT") {
		t.Errorf("second run, with the first's child still there: %q", out)
	}
	// While a run holds it, another is refused, naming the holder.
	holder := exec.Command(sh, "-c", "cd "+w+"; HOLD=3 sh tests/16-alpine.sh")
	holder.Env = append(os.Environ(), "FW_VM_LOCK_OWNER=")
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(filepath.Join(work, "vm-902.lock.d", "started")); err == nil {
			break
		}
		exec.Command(sh, "-c", "sleep 0.1").Run()
	}
	if out := run(); !strings.Contains(out, "REFUSED") || !strings.Contains(out, "another test is driving VM 902: pid") {
		t.Errorf("while held: %q", out)
	}
	_ = holder.Wait()
	// A lock whose owner is gone is stale, and taken over.
	_ = os.MkdirAll(filepath.Join(work, "vm-902.lock.d"), 0o755)
	_ = os.WriteFile(filepath.Join(work, "vm-902.lock.d", "pid"), []byte("999999\n"), 0o644)
	if out := run(); !strings.Contains(out, "GOT") || !strings.Contains(out, "isn't running: taking it") {
		t.Errorf("a stale lock: %q", out)
	}
}

// A script that sets its own EXIT trap, as test 13 and run-all.sh do, replaces the lock's
// trap, so the lock was left behind. Its trap now calls vm_unlock. The control is the same script
// with no vm_unlock in its trap, which does leave the lock.
func TestVMLockSurvivesAScriptsOwnTrap(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	src, _ := filepath.Abs("../../../test/os/vmlock.sh")
	data, _ := os.ReadFile(src)
	for _, c := range []struct {
		trap     string
		wantLeft bool
	}{{"echo mine; vm_unlock", false}, {"echo mine", true}} {
		work := t.TempDir()
		_ = os.WriteFile(filepath.Join(work, "vmlock.sh"), data, 0o644)
		script := ". ./vmlock.sh\nvm_lock \"$PWD\" 903 || exit 1\ntrap '" + c.trap + "' EXIT\nexit 0\n"
		cmd := exec.Command(sh, "-c", script)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "FW_VM_LOCK_OWNER=")
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "mine") {
			t.Fatalf("the script's own trap didn't run: %q", out)
		}
		_, err := os.Stat(filepath.Join(work, "vm-903.lock.d"))
		if left := err == nil; left != c.wantLeft {
			t.Errorf("trap %q: lock left behind is %v, want %v", c.trap, left, c.wantLeft)
		}
	}
}

// A reused pid. The recorded owner pid belongs to a live process, but not the one that took
// the lock, so the lock is stale. The control is the right start time, which keeps the lock held.
func TestVMLockPidReuse(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc here")
	}
	src, _ := filepath.Abs("../../../test/os/vmlock.sh")
	data, _ := os.ReadFile(src)
	sleeper := exec.Command(sh, "-c", "sleep 30")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() }()
	pid := strconv.Itoa(sleeper.Process.Pid)
	for _, c := range []struct {
		start string
		stale bool
	}{{"1", true}, {"", false}} {
		work := t.TempDir()
		_ = os.WriteFile(filepath.Join(work, "vmlock.sh"), data, 0o644)
		lock := filepath.Join(work, "vm-904.lock.d")
		_ = os.MkdirAll(lock, 0o755)
		_ = os.WriteFile(filepath.Join(lock, "pid"), []byte(pid+"\n"), 0o644)
		start := c.start
		if start == "" { // the process's real start time
			out, _ := exec.Command(sh, "-c", "sed 's/^.*) //' /proc/"+pid+"/stat | cut -d' ' -f20").Output()
			start = strings.TrimSpace(string(out))
		}
		_ = os.WriteFile(filepath.Join(lock, "starttime"), []byte(start+"\n"), 0o644)
		cmd := exec.Command(sh, "-c", ". ./vmlock.sh; vm_lock \"$PWD\" 904 && echo GOT")
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "FW_VM_LOCK_OWNER=")
		out, _ := cmd.CombinedOutput()
		if got := strings.Contains(string(out), "GOT"); got != c.stale {
			t.Errorf("start time %q: took the lock is %v, want %v: %s", c.start, got, c.stale, out)
		}
	}
}
