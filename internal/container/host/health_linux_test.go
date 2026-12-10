//go:build linux

package host

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/spec"
)

// fakeCrun writes a script that stands for crun and returns a Linux host that runs it.
func fakeCrun(t *testing.T, script string) *Linux {
	t.Helper()
	comp := t.TempDir()
	os.MkdirAll(filepath.Join(comp, "bin"), 0o755)
	if err := os.WriteFile(filepath.Join(comp, "bin", "crun"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Linux{P: Paths{Component: comp, Run: t.TempDir()}}
}

func execCheck(timeout time.Duration) spec.Container {
	return spec.Container{ID: "01J000000000000000000000CT", Health: spec.Health{Probe: "exec", Command: []string{"/bin/check"}, Timeout: timeout}}
}

// An exec health check that writes without end keeps 512 bytes of it and finishes in its time; one
// that leaves a process holding the pipe does not hold the check past its time, and a check that does
// not answer is failed with a reason. The controls are a quick check that passes and one that
// fails with its words kept.
func TestExecHealthIsBounded(t *testing.T) {
	ok, msg := fakeCrun(t, "echo healthy").Health(execCheck(5 * time.Second))
	if !ok || msg != "healthy" {
		t.Errorf("control, passing check: %v %q", ok, msg)
	}
	ok, msg = fakeCrun(t, "echo broken >&2; exit 3").Health(execCheck(5 * time.Second))
	if ok || msg != "broken" {
		t.Errorf("control, failing check: %v %q", ok, msg)
	}

	// 200 MiB of output in the check's time, none of it kept past 512 bytes.
	start := time.Now()
	ok, msg = fakeCrun(t, "head -c 209715200 /dev/zero | tr -c x x; echo").Health(execCheck(10 * time.Second))
	if len(msg) > healthOutput {
		t.Errorf("kept %d bytes of output, want at most %d", len(msg), healthOutput)
	}
	if !ok {
		t.Errorf("a check that exited 0 after a lot of output failed: %q", msg[:min(len(msg), 80)])
	}
	t.Logf("200 MiB of output took %v", time.Since(start))

	// Writes without end until killed: fails at its time, not later.
	start = time.Now()
	ok, msg = fakeCrun(t, "yes").Health(execCheck(500 * time.Millisecond))
	if ok || !strings.Contains(msg, "did not answer") {
		t.Errorf("an endless check: %v %q", ok, msg[:min(len(msg), 80)])
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("an endless check took %v", d)
	}

	// A process left behind holds the pipe after the check was killed at its time.
	start = time.Now()
	ok, msg = fakeCrun(t, "sleep 30 & sleep 30").Health(execCheck(300 * time.Millisecond))
	if ok || !strings.Contains(msg, "did not answer") {
		t.Errorf("a hung check: %v %q", ok, msg)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("a check with a process holding its pipe held the manager %v", d)
	}
}

// alive says whether a process is running (a zombie, killed and not yet reaped, is not).
func alive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndex(s, ")")+1:])
	return len(f) > 0 && f[0] != "Z" && f[0] != "X"
}

// A check that does not answer in its time is ended in the container too: `crun exec` killed alone left
// the command it started running there, one more on every check (CT-LAB-CHECKS-1). The fake crun starts a
// command, as the real one does, writes its pid where it is told and waits. The command is killed, with
// what it started; the controls are a process that is not in the container's cgroup, which is left alone
// whatever the pid file says, and a check that answers in time, which has nothing to end.
func TestTimedOutHealthCheckEndsItsCommand(t *testing.T) {
	script := `
pidfile=""
while [ $# -gt 0 ]; do case "$1" in --pid-file) pidfile="$2"; shift;; esac; shift; done
export dir=$(dirname "$pidfile")
sleep 60 &
echo $! > "$dir/child"
sh -c 'sleep 61 & echo $! > "$dir/grandchild"; wait' &
echo $! > "$pidfile"
wait`
	read := func(h *Linux, name string) int {
		b, err := os.ReadFile(filepath.Join(h.P.Bundle(execCheck(0).ID), name))
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	run := func(in bool) (*Linux, int, int) {
		h := fakeCrun(t, script)
		os.MkdirAll(h.P.Bundle(execCheck(0).ID), 0o755)
		old := inContainer
		inContainer = func(pid int, id string) bool { return in && id == execCheck(0).ID }
		defer func() { inContainer = old }()
		ok, msg := h.Health(execCheck(500 * time.Millisecond))
		if ok || !strings.Contains(msg, "did not answer") {
			t.Fatalf("the hung check: %v %q", ok, msg)
		}
		time.Sleep(300 * time.Millisecond) // the grandchild's file is written when its shell runs
		return h, read(h, "grandchild"), read(h, "child")
	}
	h, grand, _ := run(true)
	t.Cleanup(func() { syscall.Kill(grand, syscall.SIGKILL) })
	// The pid file named the subshell; its child, the grandchild sleeping, died with it.
	if alive(grand) {
		t.Errorf("the command's own child %d is still running after the check timed out", grand)
	}
	if _, err := os.Stat(filepath.Join(h.P.Bundle(execCheck(0).ID), "health.pid")); err == nil {
		t.Errorf("the pid file was left behind")
	}
	// Control: not in the container's cgroup, nothing is killed.
	_, grand2, _ := run(false)
	t.Cleanup(func() { syscall.Kill(grand2, syscall.SIGKILL) })
	if !alive(grand2) {
		t.Errorf("a process outside the container's cgroup was killed on the pid file's word")
	}
}

// The arguments: the pid file, and no-new-privileges only when the container has it.
func TestHealthArgs(t *testing.T) {
	a := healthArgs("/r", "fw-x", "/b/health.pid", true, []string{"/bin/sh", "-c", "true"})
	want := []string{"--root", "/r", "exec", "--pid-file", "/b/health.pid", "--no-new-privs", "fw-x", "/bin/sh", "-c", "true"}
	if !slices.Equal(a, want) {
		t.Errorf("got %v", a)
	}
	if b := healthArgs("/r", "fw-x", "/b/p", false, []string{"x"}); slices.Contains(b, "--no-new-privs") {
		t.Errorf("no-new-privs given to a container that does not have it: %v", b)
	}
}

// descendants finds a process's children and theirs, from the parent ids in /proc.
func TestDescendants(t *testing.T) {
	d := t.TempDir()
	put := func(pid, ppid int, comm string) {
		os.MkdirAll(filepath.Join(d, strconv.Itoa(pid)), 0o755)
		os.WriteFile(filepath.Join(d, strconv.Itoa(pid), "stat"), []byte(strconv.Itoa(pid)+" ("+comm+") S "+strconv.Itoa(ppid)+" 1 1 0\n"), 0o644)
	}
	put(10, 1, "a")
	put(11, 10, "b (odd) name")
	put(12, 11, "c")
	put(13, 10, "d")
	put(20, 1, "other")
	os.WriteFile(filepath.Join(d, "self"), nil, 0o644)
	got := descendants(d, 10)
	slices.Sort(got)
	if !slices.Equal(got, []int{11, 12, 13}) {
		t.Errorf("descendants of 10: %v", got)
	}
}

// cgroupHas is the check before anything is killed: the process's cgroup path must name the container.
func TestCgroupHas(t *testing.T) {
	d := t.TempDir()
	put := func(pid, text string) {
		os.MkdirAll(filepath.Join(d, pid), 0o755)
		os.WriteFile(filepath.Join(d, pid, "cgroup"), []byte(text), 0o644)
	}
	put("10", "0::/flintwall-containers/01JCT\n")
	put("11", "0::/system.slice/sshd.service\n")
	put("12", "0::/flintwall-containers/01JOTHER\n")
	for pid, want := range map[int]bool{10: true, 11: false, 12: false, 13: false} {
		if got := cgroupHas(d, pid, "01JCT"); got != want {
			t.Errorf("pid %d: %v, want %v", pid, got, want)
		}
	}
}
