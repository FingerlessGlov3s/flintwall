//go:build linux

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// A container's own root passes through the runtime directory and its bundle: search for others,
// and nothing to list. An existing 0700 directory, as the manager made it before, is opened too.
// The control is the 0700 directory before the call.
func TestPassThrough(t *testing.T) {
	run := filepath.Join(t.TempDir(), "ctr")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(run); st.Mode().Perm()&0o001 != 0 {
		t.Fatal("control: the directory is searchable already")
	}
	for _, d := range []string{run, filepath.Join(run, "01J000000000000000000000CT")} {
		if err := PassThrough(d); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if p := st.Mode().Perm(); p&0o001 == 0 || p&0o044 != 0 {
			t.Errorf("%s is %04o: not searchable, or listable, by others", d, p)
		}
	}
}

// A child the manager doesn't wait on is reaped when it ends, not left a zombie (found on the lab:
// one per shim that ended). The control: the child is there while it runs.
func TestStartReapedLeavesNoZombie(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 0.3")
	if err := startReaped(cmd, func(error) {}); err != nil {
		t.Fatal(err)
	}
	stat := filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "stat")
	if _, err := os.Stat(stat); err != nil {
		t.Fatalf("control: the child isn't there while it runs: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(stat); err != nil {
			return // gone: reaped
		}
		time.Sleep(100 * time.Millisecond) // running, or a zombie no one has reaped yet
	}
	t.Error("the child is still there, a zombie, after it ended")
}

// What's mounted under a shared mount reaches a namespace made later as a slave copy, which an
// unmount here takes away (found on the lab: a root clone held busy by ip netns exec's copy). A
// mount made before stays in sight. The control: without SharedMount the copy stays. Root only.
func TestSharedMountUnmountsReachLaterNamespaces(t *testing.T) {
	testenv.NeedRoot(t, "to mount")
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare")
	}
	for _, shared := range []bool{true, false} {
		top, err := os.MkdirTemp("", "shared")
		if err != nil {
			t.Fatal(err)
		}
		before, after := filepath.Join(top, "before"), filepath.Join(top, "after")
		os.MkdirAll(before, 0o755)
		os.MkdirAll(after, 0o755)
		if err := unix.Mount("tmpfs", before, "tmpfs", 0, "size=1m"); err != nil {
			t.Skip("can't mount here:", err)
		}
		os.WriteFile(filepath.Join(before, "mark"), []byte("x"), 0o644)
		if shared {
			if err := SharedMount(top); err != nil {
				t.Fatal(err)
			}
			info, _ := os.ReadFile("/proc/self/mountinfo")
			sharedNow := false
			for _, line := range strings.Split(string(info), "\n") {
				if f := strings.Fields(line); len(f) > 6 && f[4] == top && strings.Contains(line, " shared:") {
					sharedNow = true
				}
			}
			if !sharedNow {
				t.Error("the first SharedMount left the bind private")
			}
			// Again, as a manager after a restart does, with the bind there already.
			if err := SharedMount(top); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(before, "mark")); err != nil {
				t.Errorf("a mount made before went out of sight: %v", err)
			}
		}
		if err := unix.Mount("tmpfs", after, "tmpfs", 0, "size=1m"); err != nil {
			t.Fatal(err)
		}
		child := exec.Command(unshare, "-m", "--propagation", "slave", "sleep", "5")
		if err := child.Start(); err != nil {
			t.Skip("unshare can't run:", err)
		}
		time.Sleep(300 * time.Millisecond)
		uerr := unix.Unmount(after, 0)
		berr := unix.Unmount(before, 0)
		b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(child.Process.Pid), "mountinfo"))
		child.Process.Kill()
		child.Wait()
		// One unmount each must have left nothing here either: a mount made before and left
		// beneath a recursive bind would still be.
		host, _ := os.ReadFile("/proc/self/mountinfo")
		unix.Unmount(top, unix.MNT_DETACH)
		os.RemoveAll(top)
		if uerr != nil || berr != nil {
			t.Fatal(uerr, berr)
		}
		holds := func(info []byte, m string) bool {
			for _, line := range strings.Split(string(info), "\n") {
				if f := strings.Fields(line); len(f) > 4 && f[4] == m {
					return true
				}
			}
			return false
		}
		if holds(host, before) {
			t.Error("a mount made before is still mounted here after its unmount: it was copied, not moved")
		}
		for _, m := range []string{before, after} {
			if shared && holds(b, m) {
				t.Errorf("a later namespace still holds %s after the unmount", m)
			}
			if !shared && !holds(b, m) {
				t.Errorf("control: a private mount's copy of %s went too, so the test can't tell", m)
			}
		}
	}
}
