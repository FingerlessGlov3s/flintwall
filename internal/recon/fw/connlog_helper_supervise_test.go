package fw

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// bufConn is a helper's end that keeps what the core sends it.
type bufConn struct{ bytes.Buffer }

func (*bufConn) Close() error { return nil }

// sentFrames splits what the core sent into frames, by type.
func sentFrames(t *testing.T, b []byte) map[byte][]byte {
	t.Helper()
	out := map[byte][]byte{}
	for len(b) > 0 {
		if len(b) < 5 {
			t.Fatalf("a frame cut short: %x", b)
		}
		n := binary.LittleEndian.Uint32(b)
		out[b[4]] = b[5 : 4+n]
		b = b[4+n:]
	}
	return out
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// A-765: a helper that stops is started again, at once the first time, then after 1 s, 2 s, 4 s...
// to 30 s; each stop is counted, and an alert says what happened, including a helper that can't
// start at all (no records are being made). The control for the backoff: a helper that ran for more
// than a minute before stopping is started again after 1 s, not after the doubled wait.
func TestAStoppedHelperIsStartedAgainAndSaid(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.o.Log = quietLog()
	c.UseHelper("/nonexistent", "", "")
	h := c.helper
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type step struct {
		why    string
		err    error
		ran    time.Duration
		state  string
		fault  string
		waited time.Duration
	}
	steps := []step{
		{why: "exit status 101", ran: time.Second, state: "restarting", fault: "stopped (exit status 101)", waited: time.Second},
		{err: errors.New("fork/exec /nonexistent: no such file or directory"), state: "failed", fault: "no connection records are being made", waited: 2 * time.Second},
		{why: "signal: killed", ran: 5 * time.Second, state: "restarting", fault: "signal: killed", waited: 4 * time.Second},
		{why: "exit status 3", ran: 2 * time.Minute, state: "restarting", fault: "exit status 3", waited: time.Second}, // the control
		{why: "exit status 1", state: "restarting", waited: 2 * time.Second},
	}
	i := 0
	var waits []time.Duration
	h.supervise(ctx, c.o.Log, func() (string, error) {
		if i == len(steps) {
			cancel()
			return "", nil
		}
		now = now.Add(steps[i].ran)
		s := steps[i]
		i++
		return s.why, s.err
	}, func(d time.Duration) {
		s := steps[len(waits)]
		waits = append(waits, d)
		h.mu.Lock()
		state, restarts := h.state, h.restarts
		h.mu.Unlock()
		if state != s.state || restarts != uint64(len(waits)) || !strings.Contains(h.fault(), s.fault) {
			t.Errorf("stop %d: state %q, %d restarts, alert %q", len(waits), state, restarts, h.fault())
		}
		if d != s.waited {
			t.Errorf("stop %d: waited %s, want %s", len(waits), d, s.waited)
		}
	})
	if len(waits) != len(steps) {
		t.Fatalf("%d waits for %d stops", len(waits), len(steps))
	}
	st := map[string]any{}
	h.statusInto(st)
	if st["helper-state"] != "stopped" || st["helper-restarts"] != uint64(len(steps)) {
		t.Errorf("status %v", st)
	}
}

// The alert stays until a new helper has run for a minute; the control is the same helper within
// the minute, still an alert.
func TestAHelperAlertClearsAfterAMinuteRunning(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	h := c.helper
	h.faultMsg = "the connection log helper stopped (exit status 1)"
	h.setState("running", 4242)
	if h.fault() == "" {
		t.Fatal("the alert went as soon as it was running")
	}
	if a := c.Alerts(); len(a) != 1 || a[0].Kind != "connection-log-helper" {
		t.Errorf("alerts %v", a)
	}
	h.mu.Lock()
	h.runningSince = time.Now().Add(-61 * time.Second)
	h.mu.Unlock()
	if f := h.fault(); f != "" {
		t.Errorf("still an alert after a minute running: %q", f)
	}
	// With the log off, no helper should run, and its state is no alert
	h.faultMsg = "x"
	c.SetEnabled(false)
	if a := c.Alerts(); len(a) != 0 {
		t.Errorf("alerts with connection-log=no: %v", a)
	}
}

// What a helper that stopped had taken and not written (its connections held, its denied attempts
// still being counted) is told to the next one once, which says it in the records, with where the
// log group's numbering had got to, so what it read and never used is a gap, counted; and what it
// had waiting for logd is said to logd. The controls: a stop the core asked for loses only the held
// connections, as the helper writes its denied attempts on the way out; new sockets number from 0;
// and a helper that stopped before it ever said anything invents no loss.
func TestWhatAStoppedHelperHeldIsSaidByTheNext(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "/run/flintwall/logd-connlog.sock")
	h := c.helper
	said := func(want helperResume, logdLost uint64) {
		t.Helper()
		conn := &bufConn{}
		h.conn = conn
		h.hello()
		f := sentFrames(t, conn.Bytes())
		q, d := f['Q'], f['D']
		if len(q) != 13 || binary.LittleEndian.Uint32(q) != want.last || (q[4] == 1) != want.known || binary.LittleEndian.Uint64(q[5:]) != want.lost {
			t.Errorf("Q %x, want %+v", q, want)
		}
		if len(d) < 8 || binary.LittleEndian.Uint64(d[len(d)-8:]) != logdLost || !bytes.Contains(d, []byte("logd-connlog.sock")) {
			t.Errorf("D %x, want logd lost %d", d, logdLost)
		}
	}
	said(freshResume, 0)
	stats := map[string]uint64{"held": 3, "held-denied": 2, "log-sequence": 41, "log-sequence-known": 1, "logd-queued": 10}
	h.stats = stats
	h.stopped("exit status 1", false, false)
	said(helperResume{last: 41, known: true, lost: 5}, 10)
	said(helperResume{last: 41, known: true}, 0) // said once
	st := map[string]any{}
	h.statusInto(st)
	if st["lost-at-helper-restart"] != uint64(5) || st["logd-lost-at-helper-restart"] != uint64(10) || st["helper-last-exit"] != "exit status 1" {
		t.Errorf("status %v", st)
	}
	// Controls
	h.stats = stats
	h.stopped("exit status 0", true, false)
	said(helperResume{last: 41, known: true, lost: 3}, 10)
	h.stats = stats
	h.stopped("exit status 3", false, true)
	said(helperResume{last: freshResume.last, known: true, lost: 5}, 10)
	h.stats = nil
	h.stopped("signal: killed", false, false)
	said(helperResume{last: freshResume.last, known: true}, 0)
}

// A-802: the helper is the only engine, so a core given no path runs the box's, and one that can't
// run says no records are being made, in status and as an alert, never falling back to anything.
// The control is a helper that has said it's listening, which status then says.
func TestACoreAlwaysRunsTheHelper(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.o.Log = quietLog()
	c.UseHelper("", "", "")
	h := c.helper
	if h.path != DefaultConnLogHelper || !c.running() {
		t.Fatalf("no path given: runs %q, running %v", h.path, c.running())
	}
	if s := c.Stats(); s["engine"] != "rust" || s["listening"] != false || s["helper-state"] != "not started" {
		t.Errorf("before it starts: %v", s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tries := 0
	h.supervise(ctx, c.o.Log, func() (string, error) {
		tries++
		if tries > 1 {
			cancel()
		}
		return "", errors.New("fork/exec " + DefaultConnLogHelper + ": no such file or directory")
	}, func(time.Duration) {})
	h.setState("failed", 0) // as the stop left it, before ctx ended
	a := c.Alerts()
	if len(a) != 1 || a[0].Kind != "connection-log-helper" || !strings.Contains(a[0].Detail, "no connection records are being made") {
		t.Errorf("a helper that can't start: alerts %v", a)
	}
	// Its sockets are bound, as the core opens them before it starts the helper, and still nothing
	// listens: no helper is there to read them, and WaitListening (A-790) doesn't take them for one.
	h.bound.Store(true)
	c.moved = make(chan struct{}, 1)
	if s := c.Stats(); s["engine"] != "rust" || s["listening"] != false || s["helper-state"] != "failed" || s["helper-restarts"] != uint64(1) {
		t.Errorf("a helper that can't start: stats %v", s)
	}
	if c.WaitListening(context.Background(), 30*time.Millisecond) {
		t.Error("a helper that can't start is waited for as listening")
	}
	// The controls: a helper started on the sockets is listening before it says so itself, and
	// what it says then is status's
	h.setState("starting", 4242)
	if s := c.Stats(); s["listening"] != true || !c.WaitListening(context.Background(), time.Second) {
		t.Errorf("a helper started on bound sockets isn't listening: %v", s)
	}
	h.mu.Lock()
	h.stats = map[string]uint64{"listening": 1, "records": 9}
	h.mu.Unlock()
	if s := c.Stats(); s["listening"] != true || s["records"] != uint64(9) {
		t.Errorf("the control, a helper that's listening: %v", s)
	}
}

// A-768: connection-log=no runs no helper, as no line logs to the group and the conntrack events
// alone cost the kernel and a reader for every connection with nothing to join them to; turning it on
// again runs it. Each change wakes the log, and a reading that leaves it where it was doesn't. The
// controls are the on readings, which run it.
func TestAConnectionLogThatsOffReadsNothing(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.moved = make(chan struct{}, 1)
	c.UseHelper("/nonexistent", "", "")
	woke := func() bool {
		select {
		case <-c.moved:
			return true
		default:
			return false
		}
	}
	c.SetEnabled(true)
	if !c.running() || woke() {
		t.Errorf("on, as it starts: running %v, woke %v", c.running(), woke())
	}
	c.SetEnabled(false)
	if c.running() || !woke() {
		t.Errorf("off: running %v", c.running())
	}
	if s := c.Stats(); s["engine"] != "off" {
		t.Errorf("stats say %v", s["engine"])
	}
	c.SetEnabled(false)
	if woke() {
		t.Error("off again woke it")
	}
	c.SetEnabled(true)
	if !c.running() || !woke() {
		t.Errorf("on again: running %v", c.running())
	}
	if s := c.Stats(); s["engine"] != "rust" {
		t.Errorf("on again, stats say %v", s["engine"])
	}
}
