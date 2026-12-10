package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// conntrackd's supervision (A-774). conntrackd runs in the foreground as the core's child, in a
// session of its own so it outlives a restart of the core, with its output kept in the run
// directory: an abort is a signal and a line on stderr, which a daemonised conntrackd loses (A-84's
// "logs nothing"). Each end the core didn't ask for is recorded with how it ended and what it
// printed, and the next start waits a little longer each time it fails again, so a conntrackd
// that can't stay up is reported, not restarted at every reconcile.

const (
	// ctBackoffBase is the wait before the second start after a failure; it doubles with each
	// failure after that, up to ctBackoffMax. The first restart after an exit is at once.
	ctBackoffBase = 10 * time.Second
	ctBackoffMax  = 5 * time.Minute
	// ctStable is how long conntrackd has to stay up for its failures to be forgotten.
	ctStable = 2 * time.Minute
	// ctSettle is how long a start watches conntrackd after its socket answers: it reads the
	// kernel's table as it starts, which is where an unpatched library aborts.
	ctSettle = time.Second
)

// ctExit is one end of conntrackd, or one start that failed.
type ctExit struct {
	At     time.Time
	PID    int
	Detail string // how it ended: "killed by signal 6 (aborted)", "exited with status 1"
	Output string // the last lines it printed
}

func (e ctExit) String() string {
	s := e.At.UTC().Format(time.RFC3339) + ": " + e.Detail
	if e.Output != "" {
		s += ": " + e.Output
	}
	return s + ctHint(s)
}

// ctHint names the cause of an abort that's known: the library's assertion with timestamps on, or
// a SIGABRT it printed no assertion for. conntrackd 1.4.9 and its libraries (libnetfilter_conntrack
// 1.1.1, libnfnetlink 1.0.2, libmnl 1.0.5) never call abort() or raise() themselves: an abort inside
// them is a failed assert(), which prints "Assertion failed" first. So a signal 6 with no assertion
// was sent from outside (A-1683; N-24: the lab's own kill, read from the kernel's signal trace).
func ctHint(text string) string {
	switch {
	case strings.Contains(text, "nfct_copy") && !strings.Contains(text, "without Flintwall's patch"):
		return " (a libnetfilter_conntrack without Flintwall's patch aborts here with nf_conntrack_timestamp on)"
	case strings.Contains(text, "killed by signal 6") && !strings.Contains(text, "Assertion failed") && !strings.Contains(text, ctOutsideHint):
		return " (" + ctOutsideHint + ")"
	}
	return ""
}

// ctOutsideHint is what a SIGABRT with no assertion before it means.
const ctOutsideHint = "it printed no failed assertion first, as an abort in conntrackd or its libraries does, so the signal most likely came from another process: look for what sent it"

// ctDelay is the wait before the next start after n failures in a row.
func ctDelay(n int) time.Duration {
	if n <= 1 {
		return 0
	}
	d := ctBackoffBase
	for i := 2; i < n && d < ctBackoffMax; i++ {
		d *= 2
	}
	if d > ctBackoffMax {
		d = ctBackoffMax
	}
	return d
}

// ctState is the supervision's state, under Subsystem.mu.
type ctState struct {
	pid     int       // the conntrackd last seen running
	upSince time.Time // when it started, or was first seen
	fails   int       // failures in a row
	exits   int       // ends the core didn't ask for, since it started
	last    ctExit    // the last of them, or the last failed start
	next    time.Time // no start before this
	ended   bool      // the next start is a restart after a failure
	waited  map[int]ctExit
	// sched is what the core set on conntrackd's threads, or why it could not (HA-SCHED-1).
	sched    string
	schedPID int // the pid sched was set for
}

func (s *Subsystem) conntrackdOut() string { return filepath.Join(s.o.RunDir, "conntrackd.out") }

// watchConntrackdLocked follows conntrackd from what its daemon says: pid is its process now, 0
// when none runs. An end the core didn't ask for is recorded, with how it ended when the core was
// its parent.
func (s *Subsystem) watchConntrackdLocked(pid int) {
	if s.ctStarting {
		// A start is watching it, and says how it went.
		return
	}
	now := s.o.Now()
	c := &s.ct
	switch {
	case pid != 0:
		if pid != c.pid || c.schedPID != pid {
			s.ctApplySchedLocked(pid)
		}
		if pid != c.pid {
			c.pid, c.upSince = pid, now
			if t := procStarted(pid); !t.IsZero() && t.Before(now) {
				c.upSince = t
			}
		}
		if c.fails > 0 && now.Sub(c.upSince) >= ctStable {
			c.fails = 0
		}
	case c.pid != 0:
		ex, ok := c.waited[c.pid]
		if !ok && s.ctChild == c.pid {
			// It's this core's child, whose Wait hasn't returned yet: next time, with how it ended.
			return
		}
		if !ok {
			ex = ctExit{PID: c.pid, Detail: "it ended, how isn't known: an earlier run of the core started it"}
		}
		delete(c.waited, c.pid)
		if ex.At.IsZero() {
			ex.At = now
		}
		c.pid = 0
		s.ctFailedLocked(ex)
		s.o.Log.Error("ha: conntrackd exited", "how", ex.Detail, "output", ex.Output)
	}
}

// ctApplySchedLocked sets the realtime policy on conntrackd's threads, and keeps what the kernel said
// for conntrackd-state. A refusal is a warning in the log and in the status, not an error: state sync
// works at the default policy.
func (s *Subsystem) ctApplySchedLocked(pid int) {
	c := &s.ct
	c.schedPID = pid
	w := s.ctSched
	if w.policy == "" || pid == 0 {
		c.sched = ""
		return
	}
	got, err := setSched(pid, w.policy, w.prio)
	if err != nil {
		c.sched = fmt.Sprintf("the scheduling policy %s %d isn't applied, conntrackd runs at the default policy: %v", w.policy, w.prio, err)
		s.o.Log.Warn("ha: conntrackd's scheduling policy wasn't applied", "policy", w.policy, "priority", w.prio, "err", err)
		return
	}
	c.sched = "scheduling policy " + got
}

// ctFailedLocked counts a failure and sets when conntrackd may start again.
func (s *Subsystem) ctFailedLocked(ex ctExit) {
	c := &s.ct
	c.fails++
	c.exits++
	c.ended = true
	c.last = ex
	c.next = ex.At.Add(ctDelay(c.fails))
}

// ctHoldLocked says why conntrackd isn't started now, or "".
func (s *Subsystem) ctHoldLocked() string {
	c := &s.ct
	if c.pid != 0 || !s.o.Now().Before(c.next) {
		return ""
	}
	return fmt.Sprintf("not started again before %s, after %d failures in a row", c.next.UTC().Format(time.RFC3339), c.fails)
}

// ctStateText is conntrackd-state.
func (s *Subsystem) ctStateText(running bool) string {
	c := &s.ct
	var b strings.Builder
	if s.ctStarting {
		// Its pid file is written as it's started, but it isn't up until the start has seen its
		// socket answer: until then upSince and the restart count are the last run's (A-1684, N-24).
		fmt.Fprintf(&b, "starting since %s, not yet answering on its socket for a second", s.ctStartAt.UTC().Format(time.RFC3339))
	} else if running {
		fmt.Fprintf(&b, "running since %s", c.upSince.UTC().Format(time.RFC3339))
	} else {
		b.WriteString("stopped")
	}
	fmt.Fprintf(&b, ", %d restarts since the core started", s.restarts["conntrackd"])
	if c.exits > 0 {
		fmt.Fprintf(&b, ", %d failures (ends the core didn't ask for, and starts that failed), the last at %s", c.exits, c.last)
	}
	if running && !s.ctStarting && c.sched != "" {
		b.WriteString("; " + c.sched)
	}
	if h := s.ctHoldLocked(); h != "" {
		b.WriteString("; " + h)
	}
	return b.String()
}

// waited records how a child of this core ended.
func (s *Subsystem) waited(pid int, err error) {
	ex := ctExit{At: s.o.Now(), PID: pid, Detail: exitDetail(err), Output: tail(s.conntrackdOut(), 4, 600)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ct.waited == nil {
		s.ct.waited = map[int]ctExit{}
	}
	s.ct.waited[pid] = ex
	if s.ctChild == pid {
		s.ctChild = 0
	}
}

// tail is a file's last lines, at most max bytes, on one line.
func tail(path string, lines, max int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > 64<<10 {
		data = data[len(data)-64<<10:]
	}
	ls := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(ls) > lines {
		ls = ls[len(ls)-lines:]
	}
	out := strings.Join(ls, " | ")
	if len(out) > max {
		out = "..." + out[len(out)-max:]
	}
	return out
}

func realConntrackd(s *Subsystem) Daemon {
	return conntrackdDaemon{s: s, pidFile: filepath.Join(s.o.RunDir, "conntrackd.pid"), argv: []string{s.o.Conntrackd, "-C", s.conntrackdConf()}}
}

// conntrackdDaemon runs conntrackd in the foreground as the core's child, and writes its pid file
// for it: conntrackd writes none.
type conntrackdDaemon struct {
	s       *Subsystem
	pidFile string
	argv    []string
}

func (d conntrackdDaemon) PID() int {
	data, err := os.ReadFile(d.pidFile)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	if !procAlive(n, "conntrackd") {
		return 0
	}
	return n
}

// Start runs conntrackd and waits until its socket answers and it has stayed up a second more. An
// end before then is a failed start, with how it ended and what it printed.
func (d conntrackdDaemon) Start(ctx context.Context) error {
	os.Remove(d.pidFile)
	out, err := os.OpenFile(d.s.conntrackdOut(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cmd, err := startDetached(d.argv, out)
	out.Close()
	if err != nil {
		return fmt.Errorf("starting conntrackd: %w", err)
	}
	pid := cmd.Process.Pid
	d.s.mu.Lock()
	d.s.ctChild, d.s.ctStarting, d.s.ctStartAt = pid, true, d.s.o.Now()
	d.s.mu.Unlock()
	defer func() {
		d.s.mu.Lock()
		d.s.ctStarting = false
		d.s.mu.Unlock()
	}()
	done := make(chan struct{})
	go func() {
		d.s.waited(pid, cmd.Wait())
		close(done)
	}()
	if err := os.WriteFile(d.pidFile, []byte(fmt.Sprintf("%d\n", pid)), 0o644); err != nil {
		return err
	}
	ended := func() error {
		d.s.mu.Lock()
		ex := d.s.ct.waited[pid]
		delete(d.s.ct.waited, pid)
		d.s.mu.Unlock()
		os.Remove(d.pidFile)
		msg := "conntrackd ended as it started: " + ex.Detail
		if ex.Output != "" {
			msg += ": " + ex.Output
		}
		return errors.New(msg + ctHint(msg))
	}
	deadline := time.Now().Add(10 * time.Second)
	var answered time.Time
	for {
		select {
		case <-done:
			return ended()
		case <-ctx.Done():
			signalPID(pid, "TERM")
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if answered.IsZero() {
			if d.s.o.Exec == nil {
				answered = time.Now()
			} else if _, err := d.s.o.Exec(ctx, d.argv[0], "-C", d.argv[2], "-s", "cache"); err == nil {
				answered = time.Now()
			}
		}
		if !answered.IsZero() && time.Since(answered) >= ctSettle {
			return nil
		}
		if time.Now().After(deadline) {
			signalPID(pid, "KILL")
			<-done
			return errors.New("conntrackd didn't answer on its socket within 10 s: " + tail(d.s.conntrackdOut(), 4, 600))
		}
	}
}

// Stop ends conntrackd: SIGTERM, then SIGKILL after five seconds. Its end isn't a failure.
func (d conntrackdDaemon) Stop() error {
	pid := d.PID()
	if pid == 0 {
		return nil
	}
	if err := signalPID(pid, "TERM"); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if !procAlive(pid, "conntrackd") {
			os.Remove(d.pidFile)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	signalPID(pid, "KILL")
	time.Sleep(100 * time.Millisecond)
	if procAlive(pid, "conntrackd") {
		return errors.New("conntrackd didn't stop")
	}
	os.Remove(d.pidFile)
	return nil
}

func (d conntrackdDaemon) Signal(sig string) error {
	pid := d.PID()
	if pid == 0 {
		return errors.New("conntrackd isn't running")
	}
	return signalPID(pid, sig)
}
