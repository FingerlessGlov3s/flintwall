// Package proc starts and stops a daemon the core runs, such as snmpd or chronyd, by the pid file
// the daemon writes. The daemon detaches, so it keeps running through a restart of the core, and
// the core finds it again by its pid file. Only a process of the daemon's own name counts, so a
// stale pid file with its number reused by something else isn't taken for it.
package proc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/safefs"
)

// Daemon is one daemon.
type Daemon struct {
	// Comm is the process's name as the kernel has it, in /proc/<pid>/comm.
	Comm    string
	PIDFile string
	// Command starts it. It detaches and writes PIDFile.
	Command []string
	Env     []string
}

// PID is the daemon's process, or 0 when it isn't running.
func (d Daemon) PID() int {
	// The pid file is in the daemon's own directory: not a link, a FIFO or anything large (A-1960).
	data, err := safefs.ReadFile(d.PIDFile, 64)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	if n <= 0 || !alive(n) {
		return 0
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", n))
	if err != nil || strings.TrimSpace(string(comm)) != d.Comm {
		return 0
	}
	return n
}

// startWait bounds Start's wait for the pid file; tests shorten it.
var startWait = 10 * time.Second

// Start runs the command, and waits for the daemon's pid file to name a live process of its name. A daemon
// that isn't up by then is an error, so a restart that a commit runs fails its apply rather than leaving
// verify to find the daemon missing (A-3087).
func (d Daemon) Start(ctx context.Context) error {
	os.Remove(d.PIDFile)
	cmd := exec.CommandContext(ctx, d.Command[0], d.Command[1:]...)
	cmd.Env = DaemonEnv(os.Environ(), d.Env)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("starting %s: %v: %s", d.Comm, err, strings.TrimSpace(string(out)))
	}
	deadline := time.Now().Add(startWait)
	for time.Now().Before(deadline) {
		if d.PID() != 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s didn't come up: no live process in %s", d.Comm, d.PIDFile)
}

// Stop ends the daemon: SIGTERM, then SIGKILL after five seconds.
func (d Daemon) Stop() error {
	pid := d.PID()
	if pid == 0 {
		return nil
	}
	if err := signal(pid, "TERM"); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if !alive(pid) {
			os.Remove(d.PIDFile)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	signal(pid, "KILL")
	time.Sleep(100 * time.Millisecond)
	if alive(pid) {
		return errors.New(d.Comm + " didn't stop")
	}
	os.Remove(d.PIDFile)
	return nil
}

// Signal sends a signal by name: HUP, TERM, KILL or USR1.
func (d Daemon) Signal(sig string) error {
	pid := d.PID()
	if pid == 0 {
		return errors.New(d.Comm + " isn't running")
	}
	return signal(pid, sig)
}

// DaemonEnv is the environment a daemon the core starts gets: the core's own with TZ=UTC, so a daemon's
// logs and files do not depend on the box's time zone and a zone change disturbs nothing that did not
// change (A-1421). The daemon's own settings come last and win.
func DaemonEnv(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra)+1)
	for _, kv := range base {
		if !strings.HasPrefix(kv, "TZ=") {
			out = append(out, kv)
		}
	}
	out = append(out, "TZ=UTC")
	return append(out, extra...)
}
