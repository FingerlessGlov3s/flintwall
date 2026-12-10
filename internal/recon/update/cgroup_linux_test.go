//go:build linux

package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testCgroupRoot points the updater's runs at a parent group of this test's own, removed after it,
// so a test never touches the real one.
func testCgroupRoot(t *testing.T) string {
	t.Helper()
	old := updaterCgroupRoot
	updaterCgroupRoot = fmt.Sprintf("/sys/fs/cgroup/flintwall-updater-test-%d", os.Getpid())
	t.Cleanup(func() {
		SweepUpdaterRuns()
		os.Remove(updaterCgroupRoot)
		updaterCgroupRoot = old
	})
	return updaterCgroupRoot
}

// openDir is a directory the updater's uid can reach and write, removed after the test (t.TempDir's
// parent is root's alone).
func openDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "updater-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o777)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// A-2068: a group that can't be made is a run refused, with ErrUpdaterCgroup, and the program is
// not run at all. The positive control is the same run under a real cgroup2 parent, which writes
// its file.
func TestExecAsUpdaterRefusesWithoutItsGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	dir := openDir(t)
	mark := filepath.Join(dir, "ran")
	testCgroupRoot(t)
	if _, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", "touch "+mark); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	if _, err := os.Stat(mark); err != nil {
		t.Fatalf("positive control: the run wrote nothing: %v", err)
	}
	os.Remove(mark)
	// Not a cgroup2 file system: a plain directory.
	updaterCgroupRoot = filepath.Join(dir, "not-a-cgroup")
	_, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", "touch "+mark)
	if !errors.Is(err, ErrUpdaterCgroup) {
		t.Errorf("a run with no group of its own was not refused as such: %v", err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Errorf("the program ran with no group of its own")
	}
	// A parent that can't be made at all.
	updaterCgroupRoot = "/proc/flintwall-updater"
	if _, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", "touch "+mark); !errors.Is(err, ErrUpdaterCgroup) {
		t.Errorf("a parent that can't be made was not refused: %v", err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Errorf("the program ran with no group of its own")
	}
}

// A-2068: a cancelled run ends whole and at once, a process in a session of its own included, and
// a run whose leftover holds its output open does not hold the core until that process ends.
func TestExecAsUpdaterCancelAndHeldOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	root := testCgroupRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := ExecAsUpdater(ctx, "/bin/sh", "-c", "setsid sleep 30 </dev/null >/dev/null 2>&1 & sleep 30")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled run did not say so: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a cancelled run took %s to end", d)
	}
	// The setsid leftover still holds stdout: the run ends with its main process.
	start = time.Now()
	out, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", "setsid sleep 30 & echo started")
	if err != nil || string(out) != "started\n" {
		t.Errorf("positive control: %q %v", out, err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("a leftover holding the output held the run for %s", d)
	}
	// Every run's group is gone.
	if n := runGroups(root); n != 0 {
		t.Errorf("%d runs' groups were left", n)
	}
}

// A-2068: a run cut short by the core stopping (here the process that started it is killed) leaves
// its group with what it started; the sweep at the next start ends it and removes the group.
func TestUpdaterRunsLeftByACoreAreSwept(t *testing.T) {
	if os.Getenv("FW_UPDATER_HELPER") != "" {
		updaterCgroupRoot = os.Getenv("FW_UPDATER_CGROUP_ROOT")
		ExecAsUpdater(context.Background(), "/bin/sh", "-c", "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $! >"+os.Getenv("FW_UPDATER_HELPER")+"/pid; sleep 60")
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	root := testCgroupRoot(t)
	dir := openDir(t)
	core := exec.Command(os.Args[0], "-test.run=^TestUpdaterRunsLeftByACoreAreSwept$")
	core.Env = append(os.Environ(), "FW_UPDATER_HELPER="+dir, "FW_UPDATER_CGROUP_ROOT="+root)
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 100 && pid == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		b, _ := os.ReadFile(filepath.Join(dir, "pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if pid <= 1 {
		core.Process.Kill()
		t.Fatal("the run never started")
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	// The core dies during the run.
	core.Process.Kill()
	core.Wait()
	// Positive control: what the run started outlived the core, and its group is there.
	time.Sleep(200 * time.Millisecond)
	if !waitGone(pid, 0) {
		t.Fatalf("positive control: the run's process %d did not outlive the core", pid)
	}
	if runGroups(root) != 1 {
		t.Fatalf("positive control: %d groups left by the run, not 1", runGroups(root))
	}
	n, err := SweepUpdaterRuns()
	if err != nil || n != 1 {
		t.Errorf("sweep: %d ended, %v", n, err)
	}
	if waitGone(pid, 2*time.Second) {
		t.Errorf("the run's process %d, in a session of its own, outlived the sweep", pid)
	}
	if n := runGroups(root); n != 0 {
		t.Errorf("the sweep left %d groups", n)
	}
}

// runGroups counts the run groups below root (its other entries are the group's own files).
func runGroups(root string) int {
	ents, _ := os.ReadDir(root)
	n := 0
	for _, e := range ents {
		if e.IsDir() {
			n++
		}
	}
	return n
}
