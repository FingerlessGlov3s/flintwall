package ppp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/tz"
)

// OS is what the supervisor needs from the system. Tests replace it.
type OS interface {
	// Start runs pppd with the password on fd 3, and extra files after it, in its own process
	// group. Wait returns its exit status.
	Start(pppd string, args []string, password []byte, extra []*os.File) (pid int, wait func() int, err error)
	// Alive says whether pid is a pppd started for this client, by its command line.
	Alive(pid int, ifname, owner string) bool
	// Signal sends a signal: "term" or "kill".
	Signal(pid int, sig string)
	// Link reads an interface: whether it's there, has a carrier, its MTU and its counters.
	Link(name string) LinkState
	// Sysctl writes one, as /proc/sys/net/... does.
	Sysctl(path, value string) error
	// VLANPriority puts PPPoE's frames on a parent at a priority, or takes it off with -1.
	VLANPriority(parent string, prio int) error
	// PPPoESessions reads /proc/net/pppoe: the session id for each peer MAC on a device.
	PPPoESessions() map[string]int
	// WatchLink calls f whenever a link of that name appears, until stopped.
	WatchLink(name string, f func()) (stop func())
	// ReadFile reads a file, for the round trip file.
	ReadFile(name string) ([]byte, error)
}

// LinkState is an interface as the kernel has it.
type LinkState struct {
	Exists, Carrier    bool
	MTU                int
	RxB, TxB, RxP, TxP uint64
}

// Dialer sets up what pppd runs over, for a kind that needs more than a device: L2TP's tunnel
// and session. It returns pppd's device arguments, files to hand it, what to say of the
// attempt, and a cleanup for when pppd is gone.
type Dialer interface {
	Dial(ctx context.Context, s *Spec, note func(k, v string)) (args []string, files []*os.File, cleanup func(reason string), err error)
}

// client is one client's runtime.
type client struct {
	spec    Spec
	cancel  context.CancelFunc
	done    chan struct{}
	wake    chan struct{}
	att     *Attempt
	pid     int
	state   string // what the supervisor's doing while down
	next    time.Time
	attempt int
	failed  bool
	up      time.Time // LCP opened, for required NCPs
	stopWhy string    // a reason the supervisor gave for ending pppd
	since   time.Time // the session's start, for 60 s up
	boot    int       // sessions since this core started
	stats   LinkState
	notes   map[string]string // what a dialer said
	lcpUp   time.Time
	hooked  bool // a hook has come from this pppd
	waitFn  func() int
	cleanup func(reason string)
	logOff  int64 // where in pppd's log the supervisor starts reading: 0, or what a takeover was given
	// attSavedAt and attSaves are when the saved attempt was last written, and how many times.
	attSavedAt time.Time
	attSaves   int
	// sched is the next scheduled reconnect, held on the clock that does not step; schedFor is the session
	// start it was worked out for.
	sched    time.Time
	schedFor time.Time
}

func (s *Subsystem) logger() *slog.Logger { return s.o.Log.With("topic", s.topic) }

// runClient supervises one client until ctx ends.
func (s *Subsystem) runClient(ctx context.Context, c *client) {
	defer close(c.done)
	s.mu.Lock()
	delay := time.Duration(0)
	adopted := c.pid
	s.mu.Unlock()
	for {
		if adopted == 0 {
			if !s.waitToDial(ctx, c, delay) {
				return
			}
			if !s.dial(ctx, c) {
				s.mu.Lock()
				delay = s.nextDelay(c, delay, false)
				s.mu.Unlock()
				continue
			}
		}
		adopted = 0
		code, seen := s.follow(ctx, c)
		// What the dialer set up goes first, outside the lock, as it can report as it goes.
		s.mu.Lock()
		cleanup, why := c.cleanup, c.stopWhy
		c.cleanup = nil
		s.mu.Unlock()
		if cleanup != nil {
			if why == "" {
				why = "pppd ended"
			}
			cleanup(why)
		}
		s.mu.Lock()
		delay = s.ended(c, code, seen, delay)
		stopping := ctx.Err() != nil
		s.mu.Unlock()
		s.save()
		s.rt.Kick(c.spec.Name + " ended")
		if stopping {
			return
		}
	}
}

// waitToDial waits out the delay. It ends early on a wake, or when the parent comes back.
func (s *Subsystem) waitToDial(ctx context.Context, c *client, delay time.Duration) bool {
	s.mu.Lock()
	c.next = s.now().Add(delay)
	switch {
	case c.failed:
		c.state = "failed"
	case delay == 0:
		c.state = "dialing"
	default:
		c.state = "waiting"
	}
	s.mu.Unlock()
	parentWasUp := true
	if c.spec.Parent != "" {
		l := s.os.Link(c.spec.Parent)
		parentWasUp = l.Exists && l.Carrier
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		failed, next := c.failed, c.next
		s.mu.Unlock()
		if !failed && !s.now().Before(next) {
			if c.spec.Parent != "" {
				if l := s.os.Link(c.spec.Parent); !l.Exists {
					s.mu.Lock()
					c.state = "waiting-for-interface"
					s.mu.Unlock()
					goto wait
				}
			}
			return true
		}
	wait:
		select {
		case <-ctx.Done():
			return false
		case <-c.wake:
			s.mu.Lock()
			c.failed, c.next, c.attempt = false, s.now(), 0
			s.mu.Unlock()
		case <-tick.C:
			if c.spec.Parent != "" {
				l := s.os.Link(c.spec.Parent)
				up := l.Exists && l.Carrier
				if up && !parentWasUp {
					// The link is back: try at once, and start the delay again.
					s.logger().Info("link back, dialling now", "client", c.spec.Name, "interface", c.spec.Parent)
					s.mu.Lock()
					c.next, c.attempt = s.now(), 0
					s.mu.Unlock()
				}
				parentWasUp = up
			}
		}
	}
}

// dial starts pppd.
func (s *Subsystem) dial(ctx context.Context, c *client) bool {
	sp := c.spec
	mtu, mru := sp.MTU, sp.MRU
	var device []string
	var files []*os.File
	var cleanup func(string)
	// What a dialer said last time stays until this attempt says otherwise: the last result,
	// and the address its underlay route goes to.
	notes := map[string]string{}
	s.mu.Lock()
	for k, v := range c.notes {
		if strings.HasPrefix(k, "last-") || k == "resolved-connect-to" {
			notes[k] = v
		}
	}
	// The dialer's notes are seen as it makes them, such as the address an underlay route needs.
	c.notes = notes
	s.mu.Unlock()
	switch sp.Kind {
	case KindPPPoE:
		pm := s.os.Link(sp.Parent).MTU
		if mtu == 0 {
			mtu = AutoMTU(pm)
		}
		if mru == 0 {
			mru = AutoMTU(pm)
		}
		if err := s.os.VLANPriority(sp.Parent, sp.VLANPriority); err != nil {
			s.failAttempt(c, "vlan-priority: "+err.Error())
			return false
		}
		device = append([]string{"plugin", "pppoe.so"}, sp.PluginOpts...)
		device = append(device, "nic-"+sp.Parent)
	default:
		d := s.o.Dialers[sp.Kind]
		if d == nil {
			s.failAttempt(c, "nothing dials "+sp.Kind)
			return false
		}
		s.mu.Lock()
		c.state = "tunnel-connecting"
		s.mu.Unlock()
		var err error
		device, files, cleanup, err = d.Dial(ctx, &sp, func(k, v string) {
			s.mu.Lock()
			// A tunnel's notes carry what the server's control messages said, in names and message text of
			// its choosing and not authenticated: kept and shown as escapes, as pppd's are.
			notes[k] = hookValue(v)
			s.mu.Unlock()
		})
		if err != nil {
			s.mu.Lock()
			c.notes = notes
			s.mu.Unlock()
			s.failAttempt(c, err.Error())
			return false
		}
	}
	if sp.Kind == KindL2TP {
		// The family the attempt uses decides the default, and status says which it was.
		s.mu.Lock()
		var nm, nr string
		mtu, mru, nm, nr = L2TPAuto(&sp, notes["resolved-connect-to"])
		notes["effective-max-mtu"], notes["effective-max-mru"] = nm, nr
		s.mu.Unlock()
	}
	var pw []byte
	if sp.PasswordRef != "" && s.o.Secrets != nil {
		p, err := s.o.Secrets.Get(sp.PasswordRef)
		if err != nil {
			s.failAttempt(c, "the password can't be read: "+err.Error())
			for _, f := range files { // the tunnel's socket, which pppd will never get
				f.Close()
			}
			if cleanup != nil {
				cleanup("no password")
			}
			return false
		}
		pw = p
	}
	os.MkdirAll(s.o.RunDir, 0o700)
	os.WriteFile(LogFile(s.o.RunDir, sp.Name), nil, 0o600)
	os.Remove(RTTFile(s.o.RunDir, sp.Name))
	args := Args(&sp, s.o.RunDir, s.rt.HookSocket, mtu, mru, device, pw != nil)
	pid, wait, err := s.os.Start(s.o.Pppd, args, pw, files)
	for i := range pw {
		pw[i] = 0
	}
	for _, f := range files {
		f.Close()
	}
	if err != nil {
		s.failAttempt(c, "pppd didn't start: "+err.Error())
		if cleanup != nil {
			cleanup("pppd didn't start")
		}
		return false
	}
	s.mu.Lock()
	c.pid = pid
	c.att = NewAttempt(sp.Kind)
	c.state = ""
	c.attempt++
	c.notes = notes
	c.stopWhy = ""
	c.lcpUp = time.Time{}
	c.hooked = false
	c.waitFn = wait
	c.cleanup = cleanup
	rec := s.rec.client(sp.ID, sp.Name)
	rec.Pid, rec.Restart = pid, sp.Restart
	// A new pppd has a new log, and nothing negotiated yet.
	rec.Att, rec.LogOffset, c.logOff = nil, 0, 0
	s.mu.Unlock()
	s.save()
	s.logger().Info("dialling", "client", sp.Name, "attempt", c.attempt, "pid", pid)
	return true
}

// failAttempt records an attempt that never got as far as pppd.
func (s *Subsystem) failAttempt(c *client, why string) {
	s.mu.Lock()
	rec := s.rec.client(c.spec.ID, c.spec.Name)
	rec.LastFailure = why
	rec.AttemptsBefore++
	if rec.FirstFailure == "" {
		rec.FirstFailure = why
	}
	c.attempt++
	s.mu.Unlock()
	s.logger().Warn("attempt failed", "client", c.spec.Name, "reason", why)
	s.save()
}

// follow reads pppd's log until it exits, and returns its exit status, if seen.
func (s *Subsystem) follow(ctx context.Context, c *client) (int, bool) {
	s.mu.Lock()
	pid, wait := c.pid, c.waitFn
	if c.att == nil {
		c.att = NewAttempt(c.spec.Kind)
	}
	s.mu.Unlock()
	unwatch := s.os.WatchLink(c.spec.Name, func() {
		s.mu.Lock()
		live := c.spec.Live
		s.mu.Unlock()
		s.setSysctls(c.spec.Name, live)
	})
	defer unwatch()
	exited := make(chan int, 1)
	seen := wait != nil
	if wait != nil {
		go func() { exited <- wait() }()
	}
	f, _ := os.Open(LogFile(s.o.RunDir, c.spec.Name))
	var rd *lineReader
	// A pppd taken over is read on from where the last core had read to, with the attempt it had
	// made of the lines before: the top of the log has been given back by then.
	s.mu.Lock()
	off := c.logOff
	s.mu.Unlock()
	trimmed := off
	if f != nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Size() < off {
			off, trimmed = 0, 0
		}
		f.Seek(off, io.SeekStart)
		rd = newLineReader(f)
	}
	readLines := func() {
		defer func() { s.keepAttempt(c, off, false) }()
		if f == nil {
			if f2, err := os.Open(LogFile(s.o.RunDir, c.spec.Name)); err == nil {
				f, rd = f2, newLineReader(f2)
			} else {
				return
			}
		}
		if st, err := f.Stat(); err == nil && st.Size() < off {
			f.Seek(0, io.SeekStart)
			rd.Reset(f)
			off, trimmed = 0, 0
		}
		for {
			line, n, complete, _ := rd.next()
			if !complete {
				if n > 0 {
					// A partial line: read it again whole next time.
					f.Seek(off, io.SeekStart)
					rd.Reset(f)
				}
				return
			}
			off += int64(n)
			s.logLine(c, line)
		}
	}
	// The log is followed closely while a session comes up, and once it has been settled for a few
	// seconds a second is enough for the counters and for a pppd that has gone: events reach the
	// supervisor from the hooks and the exit, not from this poll.
	tick := time.NewTicker(followFast)
	defer tick.Stop()
	pace, lastKey, stableSince := followFast, "", s.now()
	stopSent := time.Time{}
	// Once the stop is sent a done context is ready on every turn, so it is let go of: the ticker
	// paces the loop until pppd is gone (A-2903).
	done := ctx.Done()
	for {
		select {
		case code := <-exited:
			readLines()
			return code, true
		case <-done:
			done = nil
			if stopSent.IsZero() {
				s.mu.Lock()
				if c.stopWhy == "" {
					c.stopWhy = "operator"
				}
				s.mu.Unlock()
				s.os.Signal(pid, "term")
				stopSent = s.now()
			}
		case <-tick.C:
		}
		readLines()
		if want := s.followPace(c, &lastKey, &stableSince, !stopSent.IsZero()); want != pace {
			pace = want
			tick.Reset(pace)
		}
		if !stopSent.IsZero() && s.now().Sub(stopSent) > 10*time.Second {
			s.os.Signal(pid, "kill")
		}
		if !seen && !s.os.Alive(pid, c.spec.Name, c.spec.ID) {
			readLines()
			return 0, false
		}
		s.tick(c, pid)
		if stopSent.IsZero() && ctx.Err() == nil {
			if why := s.mustEnd(c); why != "" {
				s.mu.Lock()
				c.stopWhy = why
				s.mu.Unlock()
				s.logger().Warn("ending the session", "client", c.spec.Name, "reason", why)
				s.os.Signal(pid, "term")
				stopSent = s.now()
			}
		}
		// Keep the log from growing for ever. What was read is given back, never what was not: pppd
		// appends, and a line it wrote since the read can be the one that drives the state.
		if off-trimmed > 1<<20 {
			trimmed = off
			// What a takeover needs is kept first, with the position it goes with, so that it never
			// has to read what is about to be given back.
			s.keepAttempt(c, off, true)
			if err := trimLog(LogFile(s.o.RunDir, c.spec.Name), off); err != nil {
				s.logger().Warn("trimming pppd's log", "client", c.spec.Name, "error", err)
			}
		}
	}
}

// logLine takes one line of pppd's log.
func (s *Subsystem) logLine(c *client, line string) {
	s.mu.Lock()
	ev := c.att.Line(line)
	live := c.spec.Live
	if ev == "lcp-opened" {
		c.lcpUp = s.now()
	}
	s.mu.Unlock()
	switch ev {
	case "interface":
		// pppd runs with ifname, so the interface is the client's own. The log's word is the
		// peer's text as far as pppd copies it (a concentrator's name with a line end in it makes
		// a line of the sender's choosing), so it is not kept and never names a path.
		s.mu.Lock()
		c.att.Iface = c.spec.Name
		s.mu.Unlock()
		s.setSysctls(c.spec.Name, live)
	case "auth-failed":
		s.logger().Warn("login refused", "client", c.spec.Name, "reason", c.att.Reason)
	}
}

// setSysctls makes the kernel the owner of router advertisements on the interface, as on any
// other, before IPv6CP opens (interfaces-vpn-ppp.md).
func (s *Subsystem) setSysctls(iface string, l Live) {
	if iface == "" {
		return
	}
	b := func(v bool, yes string) string {
		if v {
			return yes
		}
		return "0"
	}
	base := "/proc/sys/net/ipv6/conf/" + iface + "/"
	metric := "1024"
	if l.RAMetric > 0 {
		metric = strconv.Itoa(l.RAMetric)
	}
	for _, kv := range [][2]string{{"accept_ra", b(l.AcceptRA, "2")}, {"accept_ra_defrtr", b(l.AcceptRADefrtr, "1")}, {"autoconf", b(l.Autoconf, "1")}, {"ra_defrtr_metric", metric}} {
		if err := s.os.Sysctl(base+kv[0], kv[1]); err != nil {
			s.logger().Warn("setting a sysctl on the PPP interface", "interface", iface, "sysctl", kv[0], "error", err)
		}
	}
}

// tick samples the interface while the session's up.
func (s *Subsystem) tick(c *client, pid int) {
	l := s.os.Link(c.spec.Name)
	// Read before the lock, as the DHCPv6 client has its own.
	prefix := s.rt.PrefixOn(c.spec.Name)
	s.mu.Lock()
	if l.Exists {
		c.stats = l
	}
	// The log runs a moment behind the hooks, so what it says of the session goes into the
	// history's row as it's read.
	if rec := s.rec.Clients[c.spec.ID]; rec != nil && rec.Current != nil && c.att != nil {
		fillSession(rec.Current, rec.Env, c.att, c.notes)
		if l.Exists {
			rec.Current.MTU = l.MTU
		}
		// The delegation shows in the open row as soon as it's held, not only once the session
		// ends, and stays if it's gone by then: it was delegated during the session.
		if prefix != "" {
			rec.Current.Prefix = prefix
		}
	}
	s.mu.Unlock()
}

// mustEnd says why the supervisor has to end a session now: a required protocol that didn't
// open, or the time of day it was told to.
func (s *Subsystem) mustEnd(c *client) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, a, now := c.spec.Live, c.att, s.now()
	if !c.lcpUp.IsZero() && now.Sub(c.lcpUp) > 30*time.Second {
		if l.NeedV4 && a.IPCP != "opened" {
			return "IPCP didn't open within 30 s, and use-ipv4 is required"
		}
		if l.NeedV6 && a.IPv6CP != "opened" {
			return "IPv6CP didn't open within 30 s, and use-ipv6 is required"
		}
	}
	rec := s.rec.client(c.spec.ID, c.spec.Name)
	if l.ReconnectAt != "" && rec.Current != nil && c.scheduledNow(l.ReconnectAt, rec.Current.Started, now) {
		return "scheduled"
	}
	return ""
}

// scheduledNow says whether the first HH:MM after the session's start has come. The time is worked
// out once and kept on the clock that does not step, so a wall clock stepped forward (the first sync
// after a boot with a wrong hardware clock) does not end the session at once, and one stepped back does
// not put the reconnect off by the step. When the wall clock is seen to have stepped, the time is worked
// out again from now.
func (c *client) scheduledNow(hhmm string, started, now time.Time) bool {
	if c.sched.IsZero() || !c.schedFor.Equal(started) {
		if at := nextAt(hhmm, started); !at.IsZero() {
			c.sched, c.schedFor = now.Add(at.Round(0).Sub(now.Round(0))), started
		}
	} else if step := now.Round(0).Sub(c.sched.Round(0)) - now.Sub(c.sched); step > 5*time.Second || step < -5*time.Second {
		if at := nextAt(hhmm, now); !at.IsZero() {
			c.sched = now.Add(at.Round(0).Sub(now.Round(0)))
		}
	}
	return !c.sched.IsZero() && !now.Before(c.sched)
}

// nextAt is the first HH:MM after a time, in the local zone.
func nextAt(hhmm string, after time.Time) time.Time {
	h, m, ok := strings.Cut(hhmm, ":")
	if !ok {
		return time.Time{}
	}
	hh, _ := strconv.Atoi(h)
	mm, _ := strconv.Atoi(m)
	loc := tz.Local()
	t := after.In(loc)
	at := time.Date(t.Year(), t.Month(), t.Day(), hh, mm, 0, 0, loc)
	if !at.After(after) {
		at = at.AddDate(0, 0, 1)
	}
	return at
}

// ended handles pppd's exit, and says how long to wait before the next attempt.
func (s *Subsystem) ended(c *client, code int, seen bool, delay time.Duration) time.Duration {
	now := s.now()
	a := c.att
	rec := s.rec.client(c.spec.ID, c.spec.Name)
	exit := ""
	if seen {
		exit = ExitMeaning(code)
	}
	reason := c.stopWhy
	// A parent that lost its link is the cause of whatever pppd saw after it, a hangup or echoes
	// unanswered.
	if reason == "" && c.spec.Parent != "" {
		if l := s.os.Link(c.spec.Parent); !l.Exists || !l.Carrier {
			reason = "link down"
		}
	}
	// A tunnel that ended under pppd is why pppd saw a hangup.
	if reason == "" && c.spec.Kind == KindL2TP && c.notes["tunnel-state"] == "down" {
		reason = "the L2TP tunnel ended"
		if rc := c.notes["last-result-code"]; rc != "" {
			reason += ": " + rc
		}
	}
	if reason == "" && a != nil {
		reason = a.Reason
	}
	if reason == "" {
		reason = "pppd exited"
		if seen {
			reason += ": " + exit
		}
	}
	rec.LastExit = exit
	if !seen {
		rec.LastExit = "not seen: pppd was started by an earlier run of the core"
	}
	rec.Pid = 0
	rec.Att, rec.LogOffset, c.logOff = nil, 0, 0
	c.pid, c.waitFn = 0, nil
	if rec.Current != nil {
		cur := rec.Current
		if c.stats.Exists {
			cur.RxByte, cur.TxByte = c.stats.RxB, c.stats.TxB
		}
		if rc := c.notes["last-result-code"]; rc != "" && c.spec.Kind == KindL2TP {
			cur.ResultCode = rc
		}
		if p := s.rt.PrefixOn(c.spec.Name); p != "" {
			cur.Prefix = p
		}
		lasted := now.Sub(cur.Started)
		rec.endSession(now, reason, exit)
		rec.Env = nil
		s.logger().Warn("session ended", "client", c.spec.Name, "reason", reason, "lasted", Dur(lasted), "exit", exit)
		s.rt.Publish("ppp.session.down", c.spec.Name+": "+reason)
		c.attempt = 0
		if reason == "scheduled" || c.stopWhy == "operator" {
			return 0
		}
		if lasted >= 60*time.Second {
			return c.spec.Live.Delay
		}
		return s.nextDelay(c, delay, false)
	}
	// An attempt that never connected.
	rec.LastFailure = reason
	rec.AttemptsBefore++
	if rec.FirstFailure == "" {
		rec.FirstFailure = reason
	}
	s.logger().Warn("attempt failed", "client", c.spec.Name, "attempt", c.attempt, "reason", reason, "exit", exit)
	if c.stopWhy == "operator" {
		return 0
	}
	return s.nextDelay(c, delay, (a != nil && strings.HasPrefix(a.Reason, "authentication failed")) || (seen && code == 19))
}

// nextDelay is the backoff: doubling from reconnect-delay to reconnect-max-delay, straight to
// the longest after a refused login, and failed after maxfail attempts. Called with s.mu held.
func (s *Subsystem) nextDelay(c *client, delay time.Duration, refused bool) time.Duration {
	l := c.spec.Live
	if l.MaxFail > 0 && c.attempt >= l.MaxFail {
		c.failed = true
		c.state = "failed"
		return 0
	}
	if refused {
		return l.MaxDelay
	}
	switch {
	case delay <= 0:
		delay = l.Delay
		if delay == 0 {
			delay = time.Second / 2
		}
	default:
		delay *= 2
	}
	if delay > l.MaxDelay {
		delay = l.MaxDelay
	}
	return delay
}

var _ sync.Locker = (*sync.Mutex)(nil)

func describeEnv(env map[string]string, keys ...string) string {
	var parts []string
	for _, k := range keys {
		if v := env[k]; v != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", strings.ToLower(k), hookValue(v)))
		}
	}
	return strings.Join(parts, " ")
}

// maxLogLine is the longest line of pppd's log that is held. A longer one is read through to its
// end and dropped: the log's trimmed part reads as one line of zeroes as long as the trim, which
// would otherwise be held whole.
const maxLogLine = 16 << 10

// lineReader reads lines of pppd's log in bounded memory.
type lineReader struct{ br *bufio.Reader }

func newLineReader(r io.Reader) *lineReader { return &lineReader{bufio.NewReaderSize(r, maxLogLine)} }

func (l *lineReader) Reset(r io.Reader) { l.br.Reset(r) }

// next returns the next line, how many bytes of the file it took, and whether it ended in a line
// end. A line over maxLogLine comes back cut, and still complete if it ends.
func (l *lineReader) next() (line string, n int, complete bool, err error) {
	chunk, err := l.br.ReadSlice('\n')
	n = len(chunk)
	line = string(chunk)
	for err == bufio.ErrBufferFull {
		var more []byte
		more, err = l.br.ReadSlice('\n')
		n += len(more)
	}
	return line, n, err == nil, err
}

// keepAttempt saves what pppd's log has said so far, with the offset it was read to, when it has
// changed, or at once with force. This is what a restarted core takes over from, so it needs
// nothing from the log before the offset.
func (s *Subsystem) keepAttempt(c *client, off int64, force bool) {
	s.mu.Lock()
	if c.att == nil {
		s.mu.Unlock()
		return
	}
	rec := s.rec.client(c.spec.ID, c.spec.Name)
	snap := c.att.Snapshot()
	if !force && reflect.DeepEqual(rec.Att, snap) {
		s.mu.Unlock()
		return
	}
	// The whole record is written, history and all, so a peer that renegotiates for ever is not let
	// make a write for each poll: a change waits for the next poll at least attSaveEvery after the
	// last write, and a takeover loses no more than that. A forced save, before a trim, is
	// never held back.
	if now := s.now(); !force && now.Sub(c.attSavedAt) < attSaveEvery {
		s.mu.Unlock()
		return
	}
	c.attSavedAt = s.now()
	c.attSaves++
	rec.Att, rec.LogOffset = snap, off
	s.mu.Unlock()
	s.save()
}

// The supervisor's poll of pppd's log and of the link: close while a session negotiates, and slow
// once it has stayed as it is.
const (
	attSaveEvery = time.Second
	followFast   = 50 * time.Millisecond
	followSlow   = time.Second
	followSettle = 5 * time.Second
)

// followPace says how often to poll now: fast until LCP is open, no protocol is part way through
// its negotiation, and the state has not changed for followSettle, and always while the client is
// being stopped.
func (s *Subsystem) followPace(c *client, lastKey *string, stableSince *time.Time, stopping bool) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := c.att
	if a == nil || stopping {
		return followFast
	}
	key := a.Status + "/" + a.LCP + "/" + a.IPCP + "/" + a.IPv6CP
	if key != *lastKey {
		*lastKey, *stableSince = key, s.now()
	}
	mid := func(st string) bool { return st == "req-sent" || st == "ack-sent" || st == "ack-rcvd" }
	if a.LCP != "opened" || mid(a.IPCP) || mid(a.IPv6CP) || s.now().Sub(*stableSince) < followSettle {
		return followFast
	}
	return followSlow
}
