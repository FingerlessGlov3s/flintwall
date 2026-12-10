//go:build linux

package fetch

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultMemory is fetch-memory-max's default, and the limit when a row sends none. A pull of a
// 300 MiB layer on the lab (A-2700) peaked at 14 MiB of anonymous memory and 17 MiB in all, on both
// families: the child streams a blob to disk and holds only the buffers of its connection. The default
// is nine times that peak.
const DefaultMemory = 128 << 20

// MaxPids is the child's pids.max: a Go program's threads and nothing else, as it can't fork.
const MaxPids = 256

// CgroupRoot is where the cgroup v2 hierarchy is mounted.
var CgroupRoot = "/sys/fs/cgroup"

// Cgroup is a fetch child's own cgroup, beside the manager's and the containers', so its memory is
// counted against the limit and not against the manager's.
type Cgroup struct {
	Dir string
	f   *os.File
}

// NewCgroup makes <root><parent>/fetch-<n> with a memory limit, no swap, an OOM kill of the whole
// group, and a pid limit. Any step that fails removes it again: a child with no limit isn't run.
func NewCgroup(parent string, n int, mem int64) (*Cgroup, error) {
	if mem <= 0 {
		mem = DefaultMemory
	}
	dir := filepath.Join(CgroupRoot, parent, "fetch-"+strconv.Itoa(n))
	if err := os.Mkdir(dir, 0o755); err != nil {
		if !os.IsExist(err) {
			return nil, fmt.Errorf("the fetch cgroup: %w", err)
		}
		// A manager that died mid-pull left this one: it is no pull's now, the numbers start over.
		os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644)
		if err := removeKilled(dir); err != nil {
			return nil, fmt.Errorf("the fetch cgroup is left by an earlier pull: %w", err)
		}
		if err := os.Mkdir(dir, 0o755); err != nil {
			return nil, fmt.Errorf("the fetch cgroup: %w", err)
		}
	}
	c := &Cgroup{Dir: dir}
	for _, kv := range [][2]string{
		{"memory.max", strconv.FormatInt(mem, 10)},
		{"memory.swap.max", "0"},
		{"memory.oom.group", "1"},
		{"pids.max", strconv.Itoa(MaxPids)},
	} {
		if err := os.WriteFile(filepath.Join(dir, kv[0]), []byte(kv[1]), 0o644); err != nil {
			os.Remove(dir)
			return nil, fmt.Errorf("the fetch cgroup's %s: %w", kv[0], err)
		}
	}
	f, err := os.Open(dir)
	if err != nil {
		os.Remove(dir)
		return nil, err
	}
	c.f = f
	return c, nil
}

// FD is the directory's descriptor, for SysProcAttr.CgroupFD: the child starts inside the cgroup.
func (c *Cgroup) FD() int { return int(c.f.Fd()) }

// OOMKilled reports whether the kernel killed the group for passing its limit.
func (c *Cgroup) OOMKilled() bool {
	b, err := os.ReadFile(filepath.Join(c.Dir, "memory.events"))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && (f[0] == "oom_kill" || f[0] == "oom_group_kill") && f[1] != "0" {
			return true
		}
	}
	return false
}

// Remove closes and removes the cgroup. It is empty once the child has been waited for; a leftover
// process is killed first (cgroup.kill, kernel 5.14).
func (c *Cgroup) Remove() error {
	c.f.Close()
	os.WriteFile(filepath.Join(c.Dir, "cgroup.kill"), []byte("1"), 0o644)
	return removeKilled(c.Dir)
}

// removeKilled removes a cgroup whose processes have just been sent SIGKILL by cgroup.kill. The kill is
// asked, not done: until each process has exited the directory is busy, and one removal straight after
// the write left the cgroup behind whenever a process of the group outlived the child (CT-LAB-CHECKS-2).
// It tries again for up to 5 s.
func removeKilled(dir string) error {
	var err error
	for i := 0; i < 500; i++ {
		if err = os.Remove(dir); err == nil || os.IsNotExist(err) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}
