package ha

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// startDetached starts a daemon in a session of its own, so it outlives a restart of the core, with
// its output to out. The core is its parent until then, and reads how it ended with Wait.
func startDetached(argv []string, out *os.File) (*exec.Cmd, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd, cmd.Start()
}

// procStat is /proc/<pid>/stat's name, state and start time in clock ticks since boot.
func procStat(pid int) (comm string, state byte, start uint64, ok bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", 0, 0, false
	}
	s := string(data)
	lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if lp < 0 || rp < lp {
		return "", 0, 0, false
	}
	comm = s[lp+1 : rp]
	f := strings.Fields(s[rp+1:])
	// After the name: state is field 3, starttime field 22, so f[0] and f[19].
	if len(f) < 20 || len(f[0]) != 1 {
		return "", 0, 0, false
	}
	start, _ = strconv.ParseUint(f[19], 10, 64)
	return comm, f[0][0], start, true
}

// procAlive is whether pid is a live process of that name. It never reaps: a zombie is dead, and
// is left for the parent's Wait, which is how the core learns how its own child ended.
func procAlive(pid int, comm string) bool {
	if pid <= 0 {
		return false
	}
	c, st, _, ok := procStat(pid)
	return ok && c == comm && st != 'Z' && st != 'X'
}

// procStarted is when a process started, from its start time and the kernel's boot time.
func procStarted(pid int) time.Time {
	_, _, start, ok := procStat(pid)
	if !ok {
		return time.Time{}
	}
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			boot, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			// USER_HZ is 100 on every Linux the image runs.
			return time.Unix(boot, 0).Add(time.Duration(start) * 10 * time.Millisecond)
		}
	}
	return time.Time{}
}

func signalPID(pid int, sig string) error {
	s := map[string]syscall.Signal{"HUP": syscall.SIGHUP, "TERM": syscall.SIGTERM, "KILL": syscall.SIGKILL, "USR1": syscall.SIGUSR1}[sig]
	if s == 0 {
		return errors.New("unknown signal " + sig)
	}
	return syscall.Kill(pid, s)
}

// exitDetail says how a child ended, from Wait's error.
func exitDetail(err error) string {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		if err == nil {
			return "exited with status 0"
		}
		return err.Error()
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
		switch {
		case ws.Signaled():
			return "killed by signal " + strconv.Itoa(int(ws.Signal())) + " (" + ws.Signal().String() + ")"
		case ws.Exited():
			return "exited with status " + strconv.Itoa(ws.ExitStatus())
		}
	}
	return ee.Error()
}
