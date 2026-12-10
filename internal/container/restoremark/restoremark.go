// Package restoremark tells a volume restore that is running from one that was cut. The restore, in the
// core, receives each stream into a scratch dataset with a user property naming the process that does it;
// the container host, in the manager, lists a scratch dataset as left over unless that process is alive.
package restoremark

import (
	"os"
	"strconv"
	"strings"
)

// Prop is the user property the receive sets.
const Prop = "flintwall:restoring"

// Mine is this process's mark: its pid and when it started, so a pid that is reused is not taken for it.
func Mine() string { return mark("/proc", os.Getpid()) }

// Live says whether the process a mark names is still the one that made it. An empty or unreadable mark is
// not live.
func Live(m string) bool { return live("/proc", m) }

func mark(proc string, pid int) string {
	st, ok := startTime(proc, strconv.Itoa(pid))
	if !ok {
		return ""
	}
	return strconv.Itoa(pid) + ":" + st
}

func live(proc, m string) bool {
	pid, st, ok := strings.Cut(m, ":")
	if !ok || pid == "" || st == "" {
		return false
	}
	got, ok := startTime(proc, pid)
	return ok && got == st
}

// startTime is field 22 of /proc/<pid>/stat, counted after the command name, which may hold spaces.
func startTime(proc, pid string) (string, bool) {
	b, err := os.ReadFile(proc + "/" + pid + "/stat")
	if err != nil {
		return "", false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return "", false
	}
	return f[19], true
}
