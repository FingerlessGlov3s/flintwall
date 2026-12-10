//go:build linux

package proc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Alive() looks at a pid that may be an unrelated child of the core. It must say a
// zombie is gone without reaping it, or its owner's Wait gets ECHILD and loses the status.
func TestAliveDoesNotReapAChild(t *testing.T) {
	cmd := exec.Command("sh", "-c", "exit 3")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	// Wait for it to become a zombie: the state in /proc, without waiting on it.
	deadline := time.Now().Add(5 * time.Second)
	for !isZombie(t, pid) {
		if time.Now().After(deadline) {
			t.Fatal("the child never became a zombie")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if alive(pid) {
		t.Error("a zombie is reported alive")
	}
	err := cmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Errorf("the owner's Wait got %v, want exit status 3: alive() reaped it", err)
	}
}

func isZombie(t *testing.T, pid int) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("/proc", itoa(pid), "stat"))
	if err != nil {
		t.Fatal(err)
	}
	return zombieStat(string(b))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestAliveControls(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if !alive(cmd.Process.Pid) {
		t.Error("a running process is reported gone")
	}
	if alive(1 << 22) {
		t.Error("a pid that doesn't exist is reported alive")
	}
}

func TestZombieStatReadsTheStateAfterTheName(t *testing.T) {
	for stat, want := range map[string]bool{
		"123 (sh) Z 1 123 123 0 -1":     true,
		"123 (sh) S 1 123 123 0 -1":     false,
		"123 (a) Z b) Z 1 123 123 0 -1": true,  // a name with brackets and a state-looking word
		"123 (a) Z b) S 1 123 123 0 -1": false, // the state is the one after the last bracket
		"123 (x) X 1":                   true,
		"garbage":                       false,
	} {
		if got := zombieStat(stat); got != want {
			t.Errorf("%q: %v, want %v", stat, got, want)
		}
	}
}

// Start waits, bounded, for the daemon's pid file to name a live process of its name, and is an error when none
// comes: a command that exits without starting anything, one whose pid file names a process of another name, and one
// that names a process that is gone. The control is a daemon that does come up, which Start returns for and Stop ends.
func TestStartWaitsForTheDaemonAndFailsWhenItDoesNotComeUp(t *testing.T) {
	old := startWait
	startWait = 2 * time.Second
	t.Cleanup(func() { startWait = old })
	dir := t.TempDir()
	pid := filepath.Join(dir, "d.pid")
	for _, c := range []struct{ name, script string }{
		{"nothing started", "true"},
		{"another name", "sleep 30 >/dev/null 2>&1 & echo $! > " + pid},
		{"gone", "echo 999999 > " + pid},
	} {
		comm := "flintwalltest"
		start := time.Now()
		err := Daemon{Comm: comm, PIDFile: pid, Command: []string{"sh", "-c", c.script}}.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "didn't come up") {
			t.Errorf("%s: %v", c.name, err)
		}
		if took := time.Since(start); took < startWait || took > startWait+2*time.Second {
			t.Errorf("%s: gave up after %v, want about %v", c.name, took, startWait)
		}
		if raw, err := os.ReadFile(pid); err == nil {
			if n, _ := strconv.Atoi(strings.TrimSpace(string(raw))); n > 0 && n != 999999 {
				syscall.Kill(n, syscall.SIGKILL)
			}
		}
	}
	// Control: a daemon of the right name that writes its pid file after a moment is waited for.
	d := Daemon{Comm: "sleep", PIDFile: pid, Command: []string{"sh", "-c", "(sleep 0.5; exec sleep 30) >/dev/null 2>&1 & p=$!; sleep 0.7; echo $p > " + pid}}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("control: %v", err)
	}
	if d.PID() == 0 {
		t.Error("control: started, and no pid")
	}
	if err := d.Stop(); err != nil {
		t.Error(err)
	}
}
