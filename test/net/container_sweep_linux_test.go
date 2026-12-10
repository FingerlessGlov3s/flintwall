//go:build linux

package nettest

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestContainerClearsLeftoverNamespacesAtStart is NETRUN-1 (A-2745): a core killed with its container
// manager, as a crash does, leaves the namespace files of its containers as plain files (the binds were in
// its own mount namespace), and a container removed from the config while the box was down leaves ones nothing
// will attach again. At start the manager removes the files named for no container it holds, says so, and
// leaves the rest. Read from the file system and /proc/self/mountinfo, not from the product.
//
// Controls: before the kill the two real containers' files are bound mounts; after it they are plain files
// (the state the fix is for); a file that is not named for a container, and the held containers' own, are
// not touched by the sweep, and the held containers run again with their files bound. The two strays are
// copies of the real leftovers under a name no container has, in both directories. Namespaces are not
// family-specific; the containers are on the lab's IPv4 and IPv6 network.
// T-CT-15: namespace files nobody holds are cleared at start.
func TestContainerClearsLeftoverNamespacesAtStart(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{
		"t1": l.toolRow("t1", nil),
		"t2": l.toolRow("t2", nil),
	}, nil)
	t1, t2 := ids["t1"], ids["t2"]
	const stray = "01STRAY0000000000000000XYZ"
	nsPath := func(dir, id string) string { return dir + "/fw-" + id }
	dirs := []string{"/run/netns", "/run/flintwall/userns"}
	mounted := func(p string) bool {
		mi, _ := os.ReadFile("/proc/self/mountinfo")
		for _, ln := range strings.Split(string(mi), "\n") {
			if f := strings.Fields(ln); len(f) > 4 && f[4] == p {
				return true
			}
		}
		return false
	}
	// Mounts are in the core's own mount namespace, which the test cannot read: the host's mountinfo shows
	// the file, a plain one, and the test reads the namespace of the container's own process for the bind.
	boundInBox := func(id string) bool {
		out, _ := exec.Command("pidof", "flintwall-ctr").Output()
		pids := strings.Fields(string(out))
		if len(pids) == 0 {
			return false
		}
		mi, _ := os.ReadFile("/proc/" + pids[0] + "/mountinfo")
		for _, ln := range strings.Split(string(mi), "\n") {
			if f := strings.Fields(ln); len(f) > 4 && (f[4] == nsPath(dirs[0], id) || f[4] == nsPath(dirs[1], id)) {
				return true
			}
		}
		return false
	}
	for _, id := range []string{t1, t2} {
		if !boundInBox(id) {
			t.Fatalf("control: %s has no namespace bound in the manager's mount namespace before the kill", id)
		}
	}

	// The crash: the core, the manager and everything of the containers, killed at once.
	l.b.Kill()
	for i := 0; i < 3; i++ {
		for _, name := range []string{"flintwall-ctr", "crun"} {
			if out, _ := exec.Command("pidof", name).Output(); len(strings.Fields(string(out))) > 0 {
				exec.Command("kill", append([]string{"-9"}, strings.Fields(string(out))...)...).Run()
			}
		}
		exec.Command("sh", "-c", "for f in /sys/fs/cgroup/flintwall-containers*/*/cgroup.procs; do for p in $(cat $f 2>/dev/null); do kill -9 $p; done; done").Run()
		time.Sleep(300 * time.Millisecond)
	}
	for _, d := range dirs {
		for _, id := range []string{t1, t2} {
			p := nsPath(d, id)
			st, err := os.Lstat(p)
			if err != nil || !st.Mode().IsRegular() || mounted(p) {
				t.Fatalf("control: after the kill %s should be a plain file left behind: %v %v", p, st, err)
			}
		}
	}
	// What the config no longer holds: copies of the leftovers under another name, in both directories,
	// and a file that is not ours.
	for _, d := range dirs {
		if err := os.WriteFile(nsPath(d, stray), nil, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	other := "/run/netns/not-a-container-" + runTag
	if err := os.WriteFile(other, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(other) })

	l.b.Start()
	for _, id := range []string{t1, t2} {
		l.waitState(id, "running", 120*time.Second)
	}
	for _, d := range dirs {
		if _, err := os.Lstat(nsPath(d, stray)); !os.IsNotExist(err) {
			t.Errorf("%s is still there after the manager started: %v", nsPath(d, stray), err)
		}
	}
	if _, err := os.Lstat(other); err != nil {
		t.Errorf("a file that is not a container's was removed: %v", err)
	}
	for _, id := range []string{t1, t2} {
		if !boundInBox(id) {
			t.Errorf("%s is not bound again after the restart", id)
		}
	}
	ns, us := ctNetnsFiles(t)
	if hasID(ns, stray) || hasID(us, stray) || !hasID(ns, t1) || !hasID(ns, t2) || !hasID(us, t1) || !hasID(us, t2) {
		t.Errorf("namespaces after the restart: network %v user %v", ns, us)
	}
	// The manager's own log, on the runtime tmpfs (a removal is said, not silent).
	lb, _ := os.ReadFile(ctRunDir + "/manager.log")
	log := string(lb)
	if n := strings.Count(log, "left by a manager that was killed"); n != 2 || !strings.Contains(log, nsPath(dirs[0], stray)) || !strings.Contains(log, nsPath(dirs[1], stray)) {
		t.Errorf("the manager said %d removals, want the two strays named:\n%s", n, ctTail(log, 2000))
	}
}
