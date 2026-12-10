//go:build unix

package proc

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// alive says whether a process exists and is not a zombie. It never waits on the process: a pid
// from a stale pid file may now be an unrelated child of the core, and a Wait4 here would reap it
// and lose its owner's exit status. A zombie is read from /proc, where there is one.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	// A zombie still answers kill 0, and is gone in every way that matters.
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true // no /proc, or it went in between: kill 0 said it was there
	}
	return !zombieStat(string(stat))
}

// zombieStat reads the state letter of /proc/<pid>/stat: Z, a zombie, or X, dead. The name is
// in brackets of its own and may hold spaces and brackets, so the state follows the last one.
func zombieStat(stat string) bool {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return false
	}
	f := strings.Fields(stat[i+1:])
	return len(f) > 0 && (f[0] == "Z" || f[0] == "X")
}

func signal(pid int, sig string) error {
	s := map[string]syscall.Signal{"HUP": syscall.SIGHUP, "TERM": syscall.SIGTERM, "KILL": syscall.SIGKILL, "USR1": syscall.SIGUSR1}[sig]
	if s == 0 {
		return fmt.Errorf("unknown signal %s", sig)
	}
	return syscall.Kill(pid, s)
}
