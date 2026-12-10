//go:build linux

package host

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/logrelay"
	"flintwall.org/flintwall/internal/container/oci"
	"flintwall.org/flintwall/internal/container/spec"
)

var facilities = map[string]syslog.Priority{"daemon": syslog.LOG_DAEMON, "user": syslog.LOG_USER,
	"local0": syslog.LOG_LOCAL0, "local1": syslog.LOG_LOCAL1, "local2": syslog.LOG_LOCAL2, "local3": syslog.LOG_LOCAL3,
	"local4": syslog.LOG_LOCAL4, "local5": syslog.LOG_LOCAL5, "local6": syslog.LOG_LOCAL6, "local7": syslog.LOG_LOCAL7}

// RunShim is flintwall-ctr shim: it runs crun in the foreground, relays the container's output to
// /dev/log with the tag config gave, keeps recent-logs, notices OOM kills, and records the start and
// the exit for the manager. The container can't write /dev/log itself, and can't change the tag.
func RunShim(a ShimArgs) error {
	sl := &sysLog{}
	if err := sl.set(a.Log); err != nil {
		return err
	}
	defer sl.close()
	relay := logrelay.New(logrelay.Config{RateLimit: a.Log.RateLimit, MaxLine: a.Log.MaxLine, Buffer: a.Log.Buffer, Target: a.Log.Target}, sl.send)
	applied := a.Log
	var appliedAt time.Time
	cmd := exec.Command(a.Crun, "--root", a.CrunRoot, "run", "--bundle", a.Bundle, oci.RuntimeID(a.ID))
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	rec := ShimRecord{ShimPID: os.Getpid(), ShimStart: ProcStartTime("/proc", os.Getpid()), Mark: a.Mark}
	if err := cmd.Start(); err != nil {
		rec.Exited, rec.Exit, rec.Why = time.Now(), lifecycle.Exit{Code: -1}, err.Error()
		return WriteShim(a.Record, rec)
	}
	rec.Started = time.Now()
	if err := WriteShim(a.Record, rec); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for name, r := range map[string]io.Reader{"stdout": stdout, "stderr": stderr} {
		wg.Add(1)
		go func(name string, r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					relay.Write(name, buf[:n], time.Now())
				}
				if err != nil {
					return
				}
			}
		}(name, r)
	}
	parent := a.CgroupParent
	if parent == "" {
		parent = oci.CgroupParent
	}
	events := filepath.Join("/sys/fs/cgroup", parent, a.ID, "memory.events")
	// The parent's memory.events counts its children's OOM kills too, and outlives them.
	parentEvents := filepath.Join("/sys/fs/cgroup", parent, "memory.events")
	parentBefore := oomKills(parentEvents)
	stop := make(chan struct{})
	var oomMu sync.Mutex
	ooms := 0
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				relay.Tick(now)
				if a.LogConf != "" {
					applyLogConf(a.LogConf, &applied, &appliedAt, sl.set, relay)
				}
				if n := oomKills(events); n > 0 {
					oomMu.Lock()
					ooms = n
					oomMu.Unlock()
				}
				// Only when the manager asks, which is when someone reads the logs: writing the ring
				// whole each second a line came in cost the shim several times the output's size.
				if a.RecentReq != "" {
					if _, err := os.Stat(a.RecentReq); err == nil {
						writeRecent(a.Recent, relay)
						os.Remove(a.RecentReq)
					}
				}
			}
		}
	}()
	wg.Wait()
	werr := cmd.Wait()
	close(stop)
	relay.Flush(time.Now())
	writeRecent(a.Recent, relay)
	rec.Exited = time.Now()
	rec.Dropped = relay.Dropped()
	var ee *exec.ExitError
	switch {
	case werr == nil:
	case errors.As(werr, &ee):
		ws, _ := ee.Sys().(syscall.WaitStatus)
		code := ws.ExitStatus()
		// crun gives 128 and the signal's number for a container a signal ended.
		if code > 128 && code <= 128+64 {
			rec.Exit.Signal = unix.SignalName(syscall.Signal(code - 128))
		} else {
			rec.Exit.Code = code
		}
	default:
		rec.Exit.Code, rec.Why = -1, werr.Error()
	}
	oomMu.Lock()
	rec.Exit.OOM = OOMExit(ooms, parentBefore, oomKills(parentEvents), rec.Exit.Signal)
	oomMu.Unlock()
	// A shim the manager gave up on can come back after its container was started again: the record is then
	// the new shim's, and this exit is not written over it.
	if !recordIsMine(a.Record, rec.ShimPID) {
		return nil
	}
	return WriteShim(a.Record, rec)
}

// recordIsMine says whether the record at path still names this shim: one that was removed or names another
// shim was taken over by a later start.
func recordIsMine(path string, pid int) bool {
	cur, ok := ReadShim(path)
	return ok && cur.ShimPID == pid
}

// KillShim ends the shim a stop gave up on, by its pid and start time: a shim that was stopped by a signal, or
// blocked, would otherwise come back later and write its exit over a newer start's record. A pid
// that another process has taken is not touched.
func (h *Linux) KillShim(c spec.Container) error {
	r, ok := ReadShim(h.P.ShimFile(c.ID))
	if !ok || !r.Exited.IsZero() || r.ShimPID <= 0 {
		return nil
	}
	start, err := procStart("/proc", r.ShimPID)
	if err != nil || start == "" || (r.ShimStart != "" && start != r.ShimStart) {
		return err
	}
	if err := unix.Kill(r.ShimPID, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	// The killed shim's record is removed with it: left with no exit, the reaper would complete it within a
	// second and the watcher would hand that to the manager as an exit of the start that follows a restart
	// A shim that comes back finds the record not its own and writes nothing.
	if again, ok := ReadShim(h.P.ShimFile(c.ID)); ok && again.ShimPID == r.ShimPID && again.Exited.IsZero() {
		if err := os.Remove(h.P.ShimFile(c.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func oomKills(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "oom_kill "); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

func writeRecent(path string, r *logrelay.Relay) {
	b, _ := json.Marshal(r.Recent())
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

// sysLog is the shim's connection to the system log, which a change of log-tag, syslog-facility or
// log-target replaces while the container runs (CT-LOG-LIVE-1).
type sysLog struct {
	mu sync.Mutex
	w  *syslog.Writer
}

// set dials with the settings' facility and tag, or closes the connection for target none. A dial
// that fails leaves the old connection in place.
func (s *sysLog) set(l spec.Log) error {
	var w *syslog.Writer
	if l.Target != "none" {
		fac, ok := facilities[l.Facility]
		if !ok {
			fac = syslog.LOG_DAEMON
		}
		var err error
		if w, err = syslog.Dial("", "", fac|syslog.LOG_INFO, l.Tag); err != nil {
			return err
		}
	}
	s.mu.Lock()
	old := s.w
	s.w = w
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (s *sysLog) close() { s.set(spec.Log{Target: "none"}) }

func (s *sysLog) send(l logrelay.Line) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		return
	}
	switch l.Severity {
	case logrelay.SevErr:
		s.w.Err(l.Text)
	case logrelay.SevNotice:
		s.w.Notice(l.Text)
	default:
		s.w.Info(l.Text)
	}
}

// ProcStartTime is a process's start time in clock ticks since boot (field 22 of its stat), "" when
// the process isn't there or can't be read.
func ProcStartTime(proc string, pid int) string {
	s, _ := procStart(proc, pid)
	return s
}

// procStart is ProcStartTime that tells "not there" ("" and no error) from "could not read" (an error):
// only a missing entry means the process has ended.
func procStart(proc string, pid int) (string, error) {
	b, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		// A process that ends while its entry is read gives ESRCH, and one that ended before, ENOENT.
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return "", nil
		}
		return "", err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", errors.New("the process's stat has no name")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return "", errors.New("the process's stat is short")
	}
	return f[19], nil // the fields after the name begin at field 3, so field 22 is the 20th
}

func shimStart(pid int) (string, error) { return procStart("/proc", pid) }

// ReapShims writes an exit record for every shim that is gone without having written one, which the
// manager then reads as the container's end (the record is the manager's only word of it). The shims are
// not all the manager's children: after a restart of the manager they are adopted, and a killed one
// leaves nothing else behind.
func (h *Linux) ReapShims() { h.reapShims(shimStart) }

func (h *Linux) reapShims(startOf func(pid int) (string, error)) {
	ents, _ := os.ReadDir(h.P.Run)
	for _, e := range ents {
		path := h.P.ShimFile(e.Name())
		r, ok := ReadShim(path)
		if !ok || !ShimEnded(r, startOf) {
			continue
		}
		// A shim writes its exit record before it ends, so the record is read again now that it is known
		// to have ended: an exit it wrote a moment ago is kept, not replaced by this one.
		if again, ok := ReadShim(path); !ok || !again.Exited.IsZero() {
			continue
		}
		WriteShim(path, ShimGone(r, time.Now(), "the container's shim ended without reporting"))
	}
}
