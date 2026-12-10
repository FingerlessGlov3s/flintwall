//go:build linux

package update

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// (3): what the updater prints is bounded, so a compromised fetch can't fill the core's
// memory, and a short output still comes back whole.
func TestExecAsUpdaterBoundsItsOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	testCgroupRoot(t)
	ctx := context.Background()
	out, _, err := ExecAsUpdater(ctx, "/bin/sh", "-c", "echo hello")
	if err != nil || string(out) != "hello\n" {
		t.Fatalf("positive control: %q %v", out, err)
	}
	out, errb, err := ExecAsUpdater(ctx, "/bin/sh", "-c", "head -c 67108864 /dev/zero; head -c 67108864 /dev/zero >&2")
	if len(out) >= 64<<20 || len(errb) >= 64<<20 {
		t.Errorf("the updater's output was kept whole: %d bytes out, %d err", len(out), len(errb))
	}
	if err == nil {
		t.Errorf("an output over the limit was taken as a success")
	}
}

// A process the updater leaves behind is ended with its run, so nothing of the updater's
// uid outlives it to wait for the next run's files.
func TestExecAsUpdaterLeavesNothingRunning(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	testCgroupRoot(t)
	out, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", "sleep 30 >/dev/null 2>&1 </dev/null & echo $!")
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 1 {
		t.Fatalf("no pid: %q", out)
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	// Positive control: the child was the updater's.
	var alive bool
	for i := 0; i < 40; i++ {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		alive = err == nil && !strings.Contains(string(b), ") Z ")
		if !alive {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if alive {
		t.Errorf("the updater's background process %d outlived its run", pid)
	}
}

// A-2068: a process the updater leaves behind that has left the run's process group (setsid) is
// ended with its run all the same: it cannot leave the run's control group.
func TestExecAsUpdaterKillsAProcessThatLeftItsGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: runs as the updater's uid")
	}
	testCgroupRoot(t)
	// The child makes a session of its own; the script waits until it has, then prints the child's
	// session id, the child's pid and its own (the run's process group).
	script := `setsid sleep 30 </dev/null >/dev/null 2>&1 & p=$!
i=0; while [ $i -lt 50 ]; do s=$(cut -d' ' -f6 /proc/$p/stat 2>/dev/null); [ "$s" = "$p" ] && break; sleep 0.1; i=$((i+1)); done
echo "$s $p $$"`
	out, _, err := ExecAsUpdater(context.Background(), "/bin/sh", "-c", script)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(out))
	if len(f) != 3 {
		t.Fatalf("no pids: %q", out)
	}
	pid, _ := strconv.Atoi(f[1])
	if pid <= 1 {
		t.Fatalf("no pid: %q", out)
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	// Positive control: the child had left the run's group and session (its session is its own pid,
	// not the run's), so a kill of the process group alone would miss it.
	if f[0] != f[1] || f[0] == f[2] {
		t.Fatalf("positive control: the child did not make a session of its own: session %s, child %s, run %s", f[0], f[1], f[2])
	}
	if alive := waitGone(pid, 2*time.Second); alive {
		t.Errorf("the updater's process %d, in a session of its own, outlived its run", pid)
	}
}

// waitGone waits up to d for pid to be gone (or a zombie), and says whether it is still alive.
func waitGone(pid int, d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(b), ") Z ") {
			return false
		}
		if time.Now().After(end) {
			return true
		}
	}
}

// (2): the download's progress file is in the updater's directory. A FIFO or a link there
// doesn't hold or fill the core when status is read.
func TestProgressIsReadSafely(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	s := New(Options{FWUpdate: "x", Dir: dir, Staging: filepath.Join(dir, "staging")})
	dl := s.downloadDir()
	os.MkdirAll(dl, 0o700)
	in := installState{State: StDownloading, Version: "1.1.0"}
	// Positive control: an honest progress file is shown.
	os.WriteFile(filepath.Join(dl, progressName), []byte(`{"file":"f","version":"1.1.0","done":50,"total":100,"source":"https://updates.example.org"}`), 0o600)
	if got := s.progressText(in); !strings.Contains(got, "50 of 100") {
		t.Fatalf("positive control: %q", got)
	}
	os.Remove(filepath.Join(dl, progressName))
	if err := unix.Mkfifo(filepath.Join(dl, progressName), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- s.progressText(in) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("status waited on a FIFO at the progress file's name")
	}
	// A link to a file root alone reads is not read.
	os.Remove(filepath.Join(dl, progressName))
	secret := filepath.Join(dir, "secret.json")
	os.WriteFile(secret, []byte(`{"file":"secret","version":"9.9.9","done":1,"total":2,"source":"root's secret"}`), 0o600)
	os.Symlink(secret, filepath.Join(dl, progressName))
	if got := s.progressText(in); strings.Contains(got, "root's secret") {
		t.Errorf("the progress file was read through a link: %q", got)
	}
}

// (1): the files the core makes for the updater to read (a CA bundle, a proxy password) are
// in a directory only root can change, root's and readable by the updater's group, so the updater's
// uid has no name of them to swap for a link before an owner is set. In the updater's own directory a
// race against the chown could give any file away; a test of that race never won in 3000 tries, so
// this checks where the files are and whose they are.
func TestUpdaterInputFilesAreRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	s := New(Options{FWUpdate: "x", Dir: dir, Staging: filepath.Join(dir, "staging"),
		ExecUpdater: func(context.Context, string, ...string) ([]byte, []byte, error) { return nil, nil, nil }})
	// As a download leaves it: the updater's own directory is there, the updater's.
	if err := s.prepareDownloadDir(); err != nil {
		t.Fatal(err)
	}
	name, rm, err := s.tempFileFor([]byte("a CA bundle"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer rm()
	var st, dst unix.Stat_t
	if err := unix.Lstat(name, &st); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(filepath.Dir(name), &dst); err != nil {
		t.Fatal(err)
	}
	if dst.Uid != 0 || dst.Mode&0o022 != 0 {
		t.Errorf("the updater's input is in %s, uid %d mode %04o: the updater can change it", filepath.Dir(name), dst.Uid, dst.Mode&0o7777)
	}
	if st.Uid != 0 || st.Gid != UpdaterUID || st.Mode&0o777 != 0o640 {
		t.Errorf("the input file is uid %d gid %d mode %04o, not root's, readable by the updater's group", st.Uid, st.Gid, st.Mode&0o777)
	}
	// Positive control: the updater's group can reach and read it, and root alone writes.
	if dst.Gid != UpdaterUID || dst.Mode&0o050 != 0o050 {
		t.Errorf("the updater's group can't reach its input: gid %d mode %04o", dst.Gid, dst.Mode&0o7777)
	}
	if b, _ := os.ReadFile(name); string(b) != "a CA bundle" {
		t.Errorf("the input holds %q", b)
	}
}
