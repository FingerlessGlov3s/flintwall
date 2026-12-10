package repotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// zed runs on the image for its fault agents only (A-1499): the service points it at a zedlet
// directory it makes empty, and the build puts the service in the boot runlevel. Without either, a
// flaky disk is never faulted, or zedlets run that nobody reviewed.
func TestZedRunsWithNoZedlets(t *testing.T) {
	svc, err := os.ReadFile(filepath.Join(root, "image/overlay/etc/init.d/fw-zed"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(svc)
	if !strings.Contains(s, "-d /run/zed-no-zedlets") || !strings.Contains(s, "mkdir -p /run/zed-no-zedlets") {
		t.Error("fw-zed doesn't point zed at an empty zedlet directory it makes")
	}
	if strings.Contains(s, "/etc/zfs/zed.d") || strings.Contains(s, "/usr/libexec/zfs/zed.d") {
		t.Error("fw-zed names a directory with zedlets")
	}
	b, err := os.ReadFile(filepath.Join(root, "image/build/build-rootfs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "for s in ") && strings.HasSuffix(l, "; do add_service \"$s\" boot; done") && strings.Contains(" "+l+" ", " fw-zed ") {
			found = true
		}
	}
	if !found {
		t.Error("the build doesn't put fw-zed in the boot runlevel")
	}
}

// zed starts in a control group of its own with a 64 MiB memory limit (A-2150), and isn't started at
// all, with an alarm, when the limit can't be set. Run here: fw-zed's start, with /sys/fs/cgroup made a
// directory of the test's and start-stop-daemon a stub that records the group it started in. When a
// pool lost its only disk, an unlimited zed took the box's memory and the kernel panicked (OS test 33).
func TestZedStartsInItsOwnMemoryLimitedGroup(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	svc, err := os.ReadFile(filepath.Join(root, "image/overlay/etc/init.d/fw-zed"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, limitWritable bool, subtree string) (cg, rec, logged string, startErr error) {
		dir := filepath.ToSlash(t.TempDir())
		cg = dir + "/cgroup"
		os.MkdirAll(cg+"/zed", 0o755)
		os.WriteFile(cg+"/cgroup.subtree_control", []byte(subtree), 0o644)
		if !limitWritable {
			os.MkdirAll(cg+"/zed/memory.max", 0o755) // a write to it fails, as a missing controller's would
		}
		bin := dir + "/bin"
		os.MkdirAll(bin, 0o755)
		// The stub records its pid, the group's processes as it found them, and its arguments.
		stub := "#!/bin/sh\necho \"pid=$$ procs=$(cat " + cg + "/zed/cgroup.procs 2>/dev/null | tr -d '\\n') args=$*\" >" + dir + "/started\n"
		os.WriteFile(bin+"/start-stop-daemon", []byte(stub), 0o755)
		os.WriteFile(dir+"/common", []byte("fwlog() { echo \"$*\" >>"+dir+"/logged; }\n"), 0o644)
		script := strings.ReplaceAll(string(svc), "/sys/fs/cgroup", cg)
		script = strings.ReplaceAll(script, "/usr/libexec/flintwall/common", dir+"/common")
		script = strings.ReplaceAll(script, "mkdir -p /run/zed-no-zedlets", ":")
		os.WriteFile(dir+"/fw-zed", []byte(script), 0o644)
		cmd := exec.Command(sh, "-c", "ebegin() { :; }; eend() { return $1; }; . "+dir+"/fw-zed; start")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, startErr := cmd.CombinedOutput()
		if len(out) > 0 {
			t.Logf("start said: %s", out)
		}
		b, _ := os.ReadFile(dir + "/started")
		l, _ := os.ReadFile(dir + "/logged")
		return cg, string(b), string(l), startErr
	}

	t.Run("limited", func(t *testing.T) {
		cg, rec, logged, err := run(t, true, "cpu memory pids io\n")
		if err != nil {
			t.Errorf("start failed with its limit set: %v (logged %q)", err, logged)
		}
		if b, _ := os.ReadFile(cg + "/zed/memory.max"); strings.TrimSpace(string(b)) != "67108864" {
			t.Errorf("zed's memory.max is %q, want 67108864 (64 MiB)", b)
		}
		var pid, procs string
		for _, f := range strings.Fields(rec) {
			if v, ok := strings.CutPrefix(f, "pid="); ok {
				pid = v
			}
			if v, ok := strings.CutPrefix(f, "procs="); ok {
				procs = v
			}
		}
		if pid == "" || procs != pid {
			t.Errorf("start-stop-daemon wasn't started from inside zed's group: %q", rec)
		}
		if !strings.Contains(rec, "--start") || !strings.Contains(rec, "--exec /usr/sbin/zed") || !strings.Contains(rec, "-d /run/zed-no-zedlets") {
			t.Errorf("start-stop-daemon didn't start zed with no zedlets: %q", rec)
		}
	})
	// With the memory controller not yet on at the root, start turns it on (a regular file stands for
	// cgroup.subtree_control here, so the write replaces what it held).
	t.Run("controller turned on", func(t *testing.T) {
		cg, rec, _, err := run(t, true, "cpu pids io\n")
		if b, _ := os.ReadFile(cg + "/cgroup.subtree_control"); err != nil || strings.TrimSpace(string(b)) != "+memory" || rec == "" {
			t.Errorf("the memory controller wasn't turned on before zed started: subtree_control %q, start %v, started %q", b, err, rec)
		}
	})
	// The control for the above, and the refusal: with no limit there is no zed, and an alarm says so.
	t.Run("no limit, no zed", func(t *testing.T) {
		_, rec, logged, err := run(t, false, "cpu memory pids io\n")
		if err == nil {
			t.Error("start succeeded with no memory limit")
		}
		if rec != "" {
			t.Errorf("zed was started with no memory limit: %q", rec)
		}
		if !strings.Contains(logged, "ALARM:") || !strings.Contains(logged, "memory limit") {
			t.Errorf("no alarm for zed left unstarted: %q", logged)
		}
	})
}
