package snmpd

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// snmpd writes its log to a pipe the core reads, and the core hands each line to the log daemon on
// /dev/log, as the other daemons' logs reach it (A-2472). Nothing is written to a file, so nothing
// grows. snmpd adds a line for each request it refuses to authenticate, from a source a sender can
// forge, so those lines are counted and sent on as one event for each interval, not one each. The
// last lines that are not refusals are kept in memory, for the reason snmpd gives when it won't
// start.
const (
	logLine     = 4096 // longer lines are cut
	logKept     = 64   // lines held for the start's problems and the failure reason
	refuseEvery = time.Minute
)

// Syslog priorities, in the daemon facility.
const (
	sevWarning = 3<<3 | 4
	sevInfo    = 3<<3 | 6
)

// logTrack is what the pipe's reader holds.
type logTrack struct {
	mu          sync.Mutex
	ring        []string
	count       int // refused requests since snmpd was started
	last        string
	pending     int // refused requests not yet sent on
	pendingLast string
}

// consume reads snmpd's log from r until it ends, a line at a time and with no line held past
// logLine bytes.
func (s *Subsystem) consume(r io.Reader) {
	br := bufio.NewReaderSize(r, logLine)
	for {
		line, prefix, err := br.ReadLine()
		if len(line) > 0 {
			s.logged(string(line))
		}
		for prefix && err == nil { // the rest of a long line is dropped
			_, prefix, err = br.ReadLine()
		}
		if err != nil {
			return
		}
	}
}

// logged takes one line of snmpd's log.
func (s *Subsystem) logged(line string) {
	if m := authFailed.FindStringSubmatch(line); m != nil {
		t := &s.track
		t.mu.Lock()
		t.count++
		t.last = m[1]
		t.pending++
		t.pendingLast = m[1]
		t.mu.Unlock()
		return
	}
	t := &s.track
	t.mu.Lock()
	t.ring = append(t.ring, line)
	if len(t.ring) > logKept {
		t.ring = t.ring[len(t.ring)-logKept:]
	}
	t.mu.Unlock()
	s.syslog(sevInfo, line)
}

// flushRefused sends the refused requests since the last flush as one event.
func (s *Subsystem) flushRefused() {
	t := &s.track
	t.mu.Lock()
	n, last := t.pending, t.pendingLast
	t.pending = 0
	t.mu.Unlock()
	if n > 0 {
		s.syslog(sevWarning, fmt.Sprintf("%d requests refused authentication, the last for %s", n, last))
	}
}

// watchRefusals sends the refused requests on every interval until stop is closed.
func (s *Subsystem) watchRefusals(every time.Duration, stop <-chan struct{}) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			s.flushRefused()
			return
		case <-tk.C:
			s.flushRefused()
		}
	}
}

// resetLog forgets what the last run logged.
func (s *Subsystem) resetLog() {
	t := &s.track
	t.mu.Lock()
	t.ring, t.count, t.last, t.pending, t.pendingLast = nil, 0, "", 0, ""
	t.mu.Unlock()
}

// scanLog is the count of refused requests since snmpd was started, and the source of the last.
func (s *Subsystem) scanLog() (int, string) {
	s.track.mu.Lock()
	defer s.track.mu.Unlock()
	return s.track.count, s.track.last
}

// lastLine is the last line snmpd logged that was not a refusal.
func (s *Subsystem) lastLine() string {
	s.track.mu.Lock()
	defer s.track.mu.Unlock()
	if len(s.track.ring) == 0 {
		return ""
	}
	return s.track.ring[len(s.track.ring)-1]
}

// startProblems is the first line snmpd logged saying it couldn't use part of its config.
func (s *Subsystem) startProblems() string {
	s.track.mu.Lock()
	lines := append([]string(nil), s.track.ring...)
	s.track.mu.Unlock()
	for _, l := range lines {
		if strings.Contains(l, "mteTrigger") {
			continue
		}
		if problem.MatchString(l) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// syslog sends one message to the log daemon, or to Options.Syslog. A send that fails is dropped:
// the log daemon counts what reaches it, and monitoring does not wait on it.
func (s *Subsystem) syslog(pri int, msg string) {
	if s.o.Syslog != nil {
		s.o.Syslog(pri, msg)
		return
	}
	c, err := net.DialTimeout("unixgram", "/dev/log", time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(time.Second))
	fmt.Fprintf(c, "<%d>snmpd: %s", pri, msg)
}

// pipe is the FIFO snmpd logs to, the core's reader on it, and what stops them.
type pipe struct {
	f    *os.File
	stop chan struct{}
}

func (s *Subsystem) pipePath() string { return filepath.Join(s.o.RunDir, "snmpd.pipe") }

// openPipe makes the FIFO and starts reading it. It is opened for reading and writing, so snmpd's
// end closing at a restart does not end the read. A reader that is already there is left.
func (s *Subsystem) openPipe() error {
	s.pipeMu.Lock()
	defer s.pipeMu.Unlock()
	if s.pipe != nil {
		return nil
	}
	if err := os.MkdirAll(s.o.RunDir, 0o700); err != nil {
		return err
	}
	f, err := makePipe(s.pipePath())
	if err != nil {
		return err
	}
	p := &pipe{f: f, stop: make(chan struct{})}
	s.pipe = p
	every := s.o.RefuseEvery
	if every <= 0 {
		every = refuseEvery
	}
	go s.consume(f)
	go s.watchRefusals(every, p.stop)
	return nil
}

// closePipe ends the reader, and removes the FIFO.
func (s *Subsystem) closePipe() {
	s.pipeMu.Lock()
	defer s.pipeMu.Unlock()
	if s.pipe != nil {
		close(s.pipe.stop)
		s.pipe.f.Close()
		s.pipe = nil
	}
	os.Remove(s.pipePath())
}
