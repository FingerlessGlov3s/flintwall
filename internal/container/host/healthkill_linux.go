//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// healthArgs is crun's command line for one exec health check: the pid file lets the manager end what
// crun started when the check does not answer in its time (CT-LAB-CHECKS-1: killing crun alone left the
// command running in the container, one more on every check), and no-new-privileges follows the container's
// setting, which `crun exec` does not take from the container's config.
func healthArgs(root, id, pidFile string, noNewPrivs bool, cmd []string) []string {
	a := []string{"--root", root, "exec", "--pid-file", pidFile}
	if noNewPrivs {
		a = append(a, "--no-new-privs")
	}
	a = append(a, id)
	return append(a, cmd...)
}

// inContainer says whether a process is in the container's cgroup, read from the kernel: the pid file is
// a file a command in the container could in principle have changed, so nothing outside the container is
// killed on its word.
var inContainer = func(pid int, id string) bool { return cgroupHas("/proc", pid, id) }

// cgroupHas says whether the process's cgroup path, in procDir, names the container.
func cgroupHas(procDir string, pid int, id string) bool {
	b, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "cgroup"))
	return err == nil && strings.Contains(string(b), id)
}

// killHealth ends the command a timed-out check left in the container, and what it started: the pid in the
// file, and its descendants, each only while it is in the container's cgroup.
func killHealth(pidFile, id string) {
	defer os.Remove(pidFile)
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 || !inContainer(pid, id) {
		return
	}
	for _, p := range append(descendants("/proc", pid), pid) {
		if inContainer(p, id) {
			syscall.Kill(p, syscall.SIGKILL)
		}
	}
}

// descendants are the processes below pid, from the parent ids in procDir.
func descendants(procDir string, pid int) []int {
	ents, _ := os.ReadDir(procDir)
	kids := map[int][]int{}
	for _, e := range ents {
		p, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		st, err := os.ReadFile(filepath.Join(procDir, e.Name(), "stat"))
		if err != nil {
			continue
		}
		// "pid (comm) S ppid ...": comm may hold spaces and brackets, so the fields start after the last ")".
		s := string(st)
		i := strings.LastIndex(s, ")")
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:])
		if len(f) < 2 {
			continue
		}
		pp, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		kids[pp] = append(kids[pp], p)
	}
	var out []int
	var walk func(int)
	walk = func(p int) {
		for _, k := range kids[p] {
			out = append(out, k)
			walk(k)
		}
	}
	walk(pid)
	return out
}
