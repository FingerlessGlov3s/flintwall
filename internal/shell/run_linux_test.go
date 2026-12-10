//go:build linux

package shell

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runOpts() Options { return Options{Shell: "/bin/sh", User: "alice"} }

// A command that leaves a background child holding the output pipe still ends at the deadline,
// and the child is killed with it: the whole process group goes, not only the shell.
// Control: the same command with no deadline problem, a quick one, returns its output.
func TestRunTimeoutKillsTheGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	type res struct {
		r   Result
		err error
	}
	done := make(chan res, 1)
	start := time.Now()
	go func() {
		r, err := Run(ctx, runOpts(), "sleep 60 & echo $! > "+pidFile+"; echo begun; wait")
		done <- res{r, err}
	}()
	var got res
	select {
	case got = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Run didn't return 14 s after its deadline: a background child holds the pipe")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("Run took %s to return after a 1 s deadline", d)
	}
	if got.err == nil {
		t.Errorf("a command killed at its deadline reported no error: %+v", got.r)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the command didn't start its child: %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 {
		t.Fatalf("no pid in %q", b)
	}
	// The kill is asynchronous to the reap; give the kernel a moment, and read the truth.
	gone := false
	for i := 0; i < 50 && !gone; i++ {
		gone = syscall.Kill(pid, 0) == syscall.ESRCH || zombie(pid)
		if !gone {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !gone {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Errorf("the background child %d outlived the deadline", pid)
	}

	r, err := Run(context.Background(), runOpts(), "echo quick")
	if err != nil || strings.TrimSpace(string(r.Output)) != "quick" || r.Status != 0 {
		t.Errorf("control: a quick command: %q %d %v", r.Output, r.Status, err)
	}
}

// Something that leaves the group (setsid) and keeps the output pipe doesn't hold the call: it
// returns waitDelay after the shell ends, with the shell's status and output. What left the group
// is left running, as from a terminal.
func TestRunReturnsWhenSomethingEscapedHoldsTheOutput(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	done := make(chan Result, 1)
	go func() {
		r, _ := Run(context.Background(), runOpts(), "setsid sleep 30 & echo $! > "+pidFile+"; echo ok; exit 3")
		done <- r
	}()
	var r Result
	select {
	case r = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run didn't return: an escaped child holds the pipe")
	}
	if b, err := os.ReadFile(pidFile); err == nil {
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if d := time.Since(start); d > waitDelay+5*time.Second {
		t.Errorf("Run took %s", d)
	}
	if r.Status != 3 || strings.TrimSpace(string(r.Output)) != "ok" {
		t.Errorf("the shell's status and output were lost: %d %q", r.Status, r.Output)
	}
}

func zombie(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(f) > 0 && f[0] == "Z"
}

// Output past OutputLimit is read and dropped, not held: the result has the first OutputLimit
// bytes and says how many more there were. The command still runs to its end. Control: output
// under the limit comes back whole, not marked.
func TestRunCapsOutput(t *testing.T) {
	over := OutputLimit + 2<<20
	r, err := Run(context.Background(), runOpts(), "head -c "+strconv.Itoa(over)+" /dev/zero; echo done >&2")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Output) != OutputLimit {
		t.Errorf("kept %d bytes of %d, want the limit %d", len(r.Output), over, OutputLimit)
	}
	if r.Dropped != int64(over-OutputLimit)+5 {
		t.Errorf("dropped %d bytes, want %d", r.Dropped, over-OutputLimit+5)
	}
	if r.Status != 0 {
		t.Errorf("the command didn't run to its end: status %d", r.Status)
	}
	r, err = Run(context.Background(), runOpts(), "head -c 1000 /dev/zero")
	if err != nil || len(r.Output) != 1000 || r.Dropped != 0 {
		t.Errorf("control: 1000 bytes came back as %d, %d dropped, %v", len(r.Output), r.Dropped, err)
	}
}

// The command's environment is built from nothing: a variable in the core's own doesn't reach it.
// Control: the shell's own variables are there, and stdin is empty.
func TestRunEnvironmentIsItsOwn(t *testing.T) {
	t.Setenv("FLINTWALL_TEST_CORE_ONLY", "leaked")
	r, err := Run(context.Background(), runOpts(), "env; cat; pwd")
	if err != nil {
		t.Fatal(err)
	}
	out := string(r.Output)
	if strings.Contains(out, "FLINTWALL_TEST_CORE_ONLY") {
		t.Error("the core's environment reached the command")
	}
	for _, want := range []string{"FLINTWALL_SHELL_FOR=alice", "HOME=/", "HISTFILE=/dev/null", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("control: %s isn't in the command's environment:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "\n/\n") {
		t.Errorf("the command didn't run in /, or read something on stdin:\n%s", out)
	}
}
