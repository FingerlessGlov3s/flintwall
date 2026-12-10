package fw

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
)

// The Rust connection log (A-765, rust/connlog): flintwall-connlog, a helper process the core starts
// and supervises, the connection log's only engine (A-802). It reads both netlink sockets, which the
// core opens and hands it, puts each connection together, looks up its country and AS, writes its
// line and ships it to logd itself. The core keeps the file, the history, the settings and the
// actions; nothing changes for anyone reading the log. The frames are
// rust/connlog/src/wire.rs's: a 4-byte little-endian length of the type and body, the type byte, the
// body.

// connHelper is the core's side of the helper.
type connHelper struct {
	c    *ConnLog
	path string
	// spawn runs one helper in place of once, for a test.
	spawn func(context.Context, *slog.Logger) (string, error)
	// bound says the core has the helper's sockets open, the log group bound and the events
	// subscribed: what arrives waits in them for the helper, running or between runs.
	bound atomic.Bool
	// user is who the helper runs as, a name or uid:gid; "" runs it as the core.
	user string
	logd string

	wmu  sync.Mutex
	conn io.ReadWriteCloser

	// What the helper last said, read by Stats, PortsChanged and Joins. joinsSeq is the core's last
	// record number when the join table was asked for: a record read since may be a connection the
	// table doesn't have yet, so it's asked for again (A-803). jmu is one question at a time.
	mu       sync.Mutex
	stats    map[string]uint64
	ports    map[string]uint64
	joins    *Joins
	joinedAt time.Time
	joinsSeq uint64
	joinCh   chan *Joins
	// joinWait says a question is out: an answer nobody asked for isn't decoded, so a late one
	// doesn't sit in memory (A-867).
	joinWait atomic.Bool
	jmu      sync.Mutex
	geoGen   uint64
	geoSent  bool
	// geoBusy says a database frame is being read and sent by a goroutine of its own (a frame of
	// tens of megabytes must not hold the firewall's loop).
	geoBusy atomic.Bool
	// lastStats is when the helper's last stats frame came, in Unix nanoseconds: it sends one a tick,
	// so one that stops coming is a helper that has stopped (a hung helper is not a running one).
	lastStats atomic.Int64
	// killedFor is why the core ended a helper that was still running (under mu).
	killedFor string

	// Supervision (A-765): what status shows, and what the next start is told.
	state, lastExit, faultMsg string
	pid                       int
	restarts                  uint64
	runningSince              time.Time
	// lostRestart is what helpers that stopped held and never wrote; logdLostRestart what they had
	// waiting for logd. Both since the core started.
	lostRestart, logdLostRestart uint64
	resume                       helperResume
	// sockets is the log group's and the events socket, the core's, handed to each helper.
	sockets *helperSockets
	// done closes when the running helper has gone.
	done chan struct{}
}

// helperResume is what a new helper is told about the one before: where the log group's sequence
// numbers had got to, so a message the last one read and never used is a gap, counted, and how many
// connections it held and logd entries it had waiting, said as lost.
type helperResume struct {
	last           uint32
	known          bool
	lost, logdLost uint64
}

// freshResume is a socket nobody has read: its first message is numbered 0.
var freshResume = helperResume{last: ^uint32(0), known: true}

// joinRow is what Joined gives from the helper: a live connection's rule, NAT rules and interfaces,
// as ids into its table's names, so a row of 80,000 holds five numbers rather than five strings, as
// the same few names repeat in every row (A-867).
type joinRow struct{ rule, snat, dnat, in, out uint32 }

// joinKeep is how long the last join table is kept for the next question, and then released.
const joinKeep = time.Second

// DefaultConnLogHelper is where flintwall-connlog is on a box, and what a core given no other path
// runs. There's no other engine to fall back to: a helper that's missing or can't start is the
// connection-log-helper alert, saying no records are being made, and status says so (A-802).
const DefaultConnLogHelper = "/usr/libexec/flintwall/flintwall-connlog"

// UseHelper sets up the connection log's helper: path is flintwall-connlog ("" is
// DefaultConnLogHelper), user who it runs as, and logd the socket it ships to, or "".
func (c *ConnLog) UseHelper(path, user, logd string) {
	if path == "" {
		path = DefaultConnLogHelper
	}
	c.helper = &connHelper{c: c, path: path, user: user, logd: logd, stats: map[string]uint64{}, ports: map[string]uint64{},
		joinCh: make(chan *Joins, 1), resume: freshResume, state: "not started"}
}

// SetEnabled is connection-log: off stops the helper, as no line logs to the group then, and the
// conntrack events it'd still be sent cost the kernel and the helper for every connection with
// nothing to join them to (A-768).
func (c *ConnLog) SetEnabled(on bool) {
	c.mu.Lock()
	moved := c.off == on
	c.off = !on
	c.mu.Unlock()
	if moved && c.moved != nil {
		select {
		case c.moved <- struct{}{}:
		default:
		}
	}
}

// running says the helper should run: there is one, and the log is on.
func (c *ConnLog) running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.helper != nil && !c.off
}

// listening says the helper's sockets are bound and a helper has started on them: from then, what
// the ruleset logs to the group, and conntrack's events, are queued for it and read, and anything
// lost is counted. Bound sockets with no helper that can start (a missing binary) aren't listening:
// nothing would ever read them (A-802).
func (c *ConnLog) listening() bool {
	return c.running() && c.helper.bound.Load() && c.helper.started()
}

// started says a helper process has been started and hasn't stopped.
func (h *connHelper) started() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state == "starting" || h.state == "running"
}

// WaitListening waits up to d for the helper to be listening, and says whether it is. A core whose
// log isn't running (Listen not started, as in a test of the compiler, or off Linux) doesn't wait.
// The firewall waits before it loads a ruleset that logs to the group while the log was off, so no
// connection's message reaches a group nobody has bound, which the kernel drops uncounted (A-790).
// A helper that can't start makes this wait run out, which the firewall logs, beside the alert.
func (c *ConnLog) WaitListening(ctx context.Context, d time.Duration) bool {
	c.mu.Lock()
	started := c.moved != nil
	c.mu.Unlock()
	if !started {
		return true
	}
	end := time.Now().Add(d)
	for !c.listening() {
		if time.Now().After(end) || ctx.Err() != nil {
			return false
		}
		sleep(ctx, 10*time.Millisecond)
	}
	return true
}

func putStr(b []byte, s string) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func putBytes(b, v []byte) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

func appendFrame(b []byte, typ byte, body []byte) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(body)+1))
	b = append(b, typ)
	return append(b, body...)
}

// encodeMeta is the 'M' frame's body: each prefix and what it means, in prefix order.
func encodeMeta(m map[string]nft.Meta) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(keys)))
	for _, k := range keys {
		x := m[k]
		for _, s := range []string{k, x.Kind, x.RowID, x.Name, x.From, x.To, x.Verdict} {
			b = putStr(b, s)
		}
		if x.Both {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		b = putStr(putStr(b, x.Mark), x.MarkKind)
	}
	return b
}

func encodeCommit(commit int, seq uint64) []byte {
	b := binary.LittleEndian.AppendUint64(nil, uint64(int64(commit)))
	return binary.LittleEndian.AppendUint64(b, seq)
}

// encodeGeo is a trace's 'G' frame: the files by name, found beside the trace.
func encodeGeo(country, asn, matchOn string) []byte {
	return putStr(putStr(putStr(nil, country), asn), matchOn)
}

// encodeResume is the 'Q' frame.
func encodeResume(r helperResume) []byte {
	b := binary.LittleEndian.AppendUint32(nil, r.last)
	if r.known {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return binary.LittleEndian.AppendUint64(b, r.lost)
}

// helperWriteTimeout is how long a frame has to be taken by the helper. The IP database's frame is
// tens of megabytes, more than the socket pair holds, so a helper that has stopped reading would
// hold a send for ever, and send is called from the firewall's loop and the commit path.
// A var for the test.
var helperWriteTimeout = 20 * time.Second

// send writes one frame to the helper, if it's there, and says whether it was. A helper that does
// not take it in helperWriteTimeout is closed on: its connection ends, and it is started again.
func (h *connHelper) send(typ byte, body []byte) bool {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.conn == nil {
		return false
	}
	if d, ok := h.conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(helperWriteTimeout))
	}
	if _, err := h.conn.Write(appendFrame(nil, typ, body)); err != nil {
		h.conn.Close()
		h.conn = nil
		return false
	}
	return true
}

// hello gives a new helper everything it needs: what prefixes mean, the commit and the next
// sequence number, what the helper before it left, the IP database, and logd's socket.
func (h *connHelper) hello() {
	c := h.c
	c.mu.Lock()
	meta, commit, seq := encodeMeta(c.logMeta), c.commit, c.seq
	c.mu.Unlock()
	h.send('M', meta)
	h.send('C', encodeCommit(commit, seq))
	h.mu.Lock()
	r := h.resume
	h.resume.lost, h.resume.logdLost = 0, 0 // said once
	h.geoSent = false
	h.mu.Unlock()
	h.send('Q', encodeResume(r))
	h.tick()
	h.send('D', binary.LittleEndian.AppendUint64(putStr(nil, h.logd), r.logdLost))
}

// tick passes on a change of the IP database's files, as Tick is called about ten times a second:
// the files themselves, so the helper reads nothing of the box's, and needs no access to them. It
// reads them in whole and locks them in memory before they replace what it has (A-759).
func (h *connHelper) tick() {
	if h.c.geoSrc == nil {
		return
	}
	cty, asn, matchOn, gen := h.c.geoSrc()
	h.mu.Lock()
	if h.geoSent && gen == h.geoGen {
		h.mu.Unlock()
		return
	}
	// One frame is made and sent at a time, by a goroutine: reading two files of tens of megabytes
	// and writing them (up to helperWriteTimeout) is not for the firewall's loop or the commit path.
	// A newer generation seen meanwhile is sent by the next tick after this one is done.
	if !h.geoBusy.CompareAndSwap(false, true) {
		h.mu.Unlock()
		return
	}
	h.geoSent, h.geoGen = true, gen
	h.mu.Unlock()
	go func() { // the database frame
		defer h.geoBusy.Store(false)
		read := func(p string) []byte {
			if p == "" {
				return nil
			}
			b, err := readDatabaseFile(p)
			if err != nil {
				h.c.o.Log.Warn("connection log helper: the IP database", "file", p, "error", err)
				return nil
			}
			return b
		}
		h.send('g', putStr(putBytes(putBytes(nil, read(cty)), read(asn)), matchOn))
	}()
}

// setState is what status says the helper is doing.
func (h *connHelper) setState(state string, pid int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state, h.pid = state, pid
	if state == "running" {
		h.runningSince = time.Now()
	}
}

// fault is the alert while the helper isn't running as it should: missing, failing to start, or
// started again within the last minute. Nothing silent: a helper that stopped is an alert until a new
// one has run for a minute, and status keeps the count and the last reason.
func (h *connHelper) fault() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.faultMsg == "" {
		return ""
	}
	if h.state == "running" && time.Since(h.runningSince) > time.Minute {
		h.faultMsg = ""
		return ""
	}
	return h.faultMsg
}

// statusInto adds the helper's state to a status map.
func (h *connHelper) statusInto(out map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out["helper-state"] = h.state
	out["helper-pid"] = h.pid
	out["helper-restarts"] = h.restarts
	out["helper-last-exit"] = h.lastExit
	out["lost-at-helper-restart"] = h.lostRestart
	out["logd-lost-at-helper-restart"] = h.logdLostRestart
}

// stopped records a helper that has gone: why, and what it held and never wrote, which the next
// one says in the records (lost) and to logd (logdLost). asked is a stop the core asked for, after
// which the helper wrote the denied attempts it held. fresh says the sockets are new, so their
// numbering starts again.
func (h *connHelper) stopped(why string, asked, fresh bool) {
	if h.c != nil {
		// What it held is lost, or written by now if it was asked to stop, and the attempts' lines
		// came before its end: none is held by a helper that's gone (A-803).
		h.c.mu.Lock()
		h.c.held = nil
		h.c.mu.Unlock()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastExit = why
	h.pid = 0
	h.joins = nil // the next one's table is its own
	s := h.stats
	if s != nil {
		lost := s["held"]
		if !asked {
			lost += s["held-denied"]
		}
		h.resume = helperResume{last: uint32(s["log-sequence"]), known: s["log-sequence-known"] != 0, lost: h.resume.lost + lost, logdLost: h.resume.logdLost + s["logd-queued"]}
		h.lostRestart += lost
		h.logdLostRestart += s["logd-queued"]
	}
	if fresh {
		h.resume.last, h.resume.known = freshResume.last, freshResume.known
	}
	h.stats = nil
}

// supervise runs once again whenever it returns, until ctx ends: after 1 s, doubling to 30 s while
// it keeps stopping within a minute, and after 1 s again once one has run for a minute. Each stop is logged, counted, and an
// alert until a new helper has run for a minute; what the one that stopped held is said as lost by
// the next (stopped). A helper that can't start at all, missing or refused, is an alert saying no
// records are being made. once's err is a failure to start; why is how a started helper ended.
func (h *connHelper) supervise(ctx context.Context, log *slog.Logger, once func() (why string, err error), wait func(time.Duration)) {
	now := time.Now
	if h.c != nil && h.c.o.Now != nil {
		now = h.c.o.Now
	}
	backoff := time.Second
	for ctx.Err() == nil {
		started := now()
		why, err := once()
		if ctx.Err() != nil {
			break
		}
		if now().Sub(started) > time.Minute {
			backoff = time.Second
		}
		h.mu.Lock()
		h.restarts++
		if err != nil {
			h.state = "failed"
			h.faultMsg = fmt.Sprintf("the connection log helper can't run (%v), so no connection records are being made; it's tried again, backing off to every 30 s", err)
		} else {
			h.state = "restarting"
			h.faultMsg = fmt.Sprintf("the connection log helper stopped (%s) and is started again; what it held is counted in lost-at-helper-restart and said in the records", why)
		}
		msg := h.faultMsg
		h.mu.Unlock()
		log.Error("connection log helper", "error", msg, "again-in", backoff.String())
		wait(backoff)
		backoff = min(2*backoff, 30*time.Second)
	}
	h.setState("stopped", 0)
}

// helperStatsTimeout is how long a running helper may go without a stats frame, which it sends every
// tick, ten times a second. A helper that sends none for this long has stopped (a hung join, a thread
// that is waiting for ever): it is ended, started again, and said, as one that exited would be. A
// helper still starting, loading the IP database, is given helperStartTimeout. A var for the tests.
var (
	helperStatsTimeout = 5 * time.Second
	helperStartTimeout = 30 * time.Second
)

// watch ends the helper when its stats frames stop. It looks at a fifth of the timeout, and returns
// when stop closes. kill ends the helper; why says to the supervisor that it was this that did.
func (h *connHelper) watch(stop <-chan struct{}, kill func(), now func() time.Time) {
	h.lastStats.Store(now().UnixNano())
	every := helperStatsTimeout / 5
	if every <= 0 {
		every = time.Millisecond
	}
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
		}
		h.mu.Lock()
		running := h.state == "running"
		h.mu.Unlock()
		limit := helperStatsTimeout
		if !running {
			limit = helperStartTimeout
		}
		silent := now().Sub(time.Unix(0, h.lastStats.Load()))
		if silent > limit {
			h.mu.Lock()
			h.killedFor = fmt.Sprintf("it sent no stats frame for %s", limit)
			h.mu.Unlock()
			kill()
			return
		}
	}
}

// errHelperFrame is a frame no helper would send.
var errHelperFrame = errors.New("a frame of impossible length from the helper")

// helperExitConfine is the helper's exit status when it could not install its system call filter and
// memory limit: it does not run unconfined (S-4).
const helperExitConfine = 4

func exitWords(code int, signal string) string {
	if signal != "" {
		return "signal: " + signal
	}
	if code == helperExitConfine {
		return "exit status " + strconv.Itoa(code) + " (it could not confine itself with its system call filter and memory limit, so it does not run)"
	}
	return "exit status " + strconv.Itoa(code)
}

// serve reads the helper's frames until it goes. warn is told what it says.
func (h *connHelper) serve(r io.Reader, warn func(string)) error {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint32(hdr[:])
		if n == 0 || n > 256<<20 {
			return errHelperFrame
		}
		// Read what arrives, not a buffer of the size the header claims: a header of 256 MiB over
		// four bytes costs four.
		f, err := readFrame(r, int64(n))
		if err != nil {
			return err
		}
		h.frame(f[0], f[1:], warn)
	}
}

func (h *connHelper) frame(typ byte, body []byte, warn func(string)) {
	switch typ {
	case 'R':
		h.c.helperLines(body)
	case 'H':
		h.c.helperHeld(body)
	case 'S':
		stats, ports, ok := decodeStats(body)
		if ok {
			h.lastStats.Store(time.Now().UnixNano())
			h.mu.Lock()
			h.stats, h.ports = stats, ports
			if h.state == "starting" {
				h.state, h.runningSince = "running", time.Now()
			}
			h.mu.Unlock()
		}
	case 'j':
		if !h.joinWait.Load() {
			break // nobody is waiting: not decoded, so it holds no memory
		}
		if j, ok := decodeJoins(body); ok {
			select {
			case h.joinCh <- j:
			default:
			}
		}
	case 'W':
		warn(string(body))
	}
}

// maxHeld is the most denied attempts the core holds for the helper, as many as the helper holds
// itself (its DENIED_LIMIT); a sequence number past it is counted and not kept.
const maxHeld = 200_000

type frameReader struct{ b []byte }

func (r *frameReader) u32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.LittleEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *frameReader) u64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.LittleEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v, true
}

func (r *frameReader) str() (string, bool) {
	n, ok := r.u32()
	if !ok || int(n) > len(r.b) {
		return "", false
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s, true
}

func decodeStats(b []byte) (map[string]uint64, map[string]uint64, bool) {
	r := &frameReader{b}
	read := func() (map[string]uint64, bool) {
		n, ok := r.u32()
		if !ok {
			return nil, false
		}
		if int64(n) > int64(len(r.b))/12 { // an item is a length, a name and a number: 12 bytes at least
			return nil, false
		}
		m := make(map[string]uint64, n)
		for range n {
			k, ok1 := r.str()
			v, ok2 := r.u64()
			if !ok1 || !ok2 {
				return nil, false
			}
			m[k] = v
		}
		return m, true
	}
	s, ok1 := read()
	p, ok2 := read()
	return s, p, ok1 && ok2
}

func decodeJoins(b []byte) (*Joins, bool) {
	r := &frameReader{b}
	n, ok := r.u32()
	if !ok {
		return nil, false
	}
	if int64(n) > int64(len(r.b))/24 { // a row is an id and five lengths: 24 bytes at least
		return nil, false
	}
	t := &Joins{names: []string{""}, rows: make(map[uint32]joinRow, n)}
	ids := map[string]uint32{"": 0}
	for range n {
		id, ok := r.u32()
		if !ok {
			return nil, false
		}
		var f [5]uint32
		for i := range f {
			l, ok := r.u32()
			if !ok || int(l) > len(r.b) {
				return nil, false
			}
			raw := r.b[:l]
			r.b = r.b[l:]
			v, seen := ids[string(raw)] // no copy for a lookup
			if !seen {
				name := string(raw)
				v = uint32(len(t.names))
				t.names = append(t.names, name)
				ids[name] = v
			}
			f[i] = v
		}
		t.rows[id] = joinRow{f[0], f[1], f[2], f[3], f[4]}
	}
	return t, true
}

// joined is the helper's join table. The last answer is kept for up to a second while no record has
// come since it, so a view's many rows ask once; a record read since it was asked for may be a
// connection it doesn't have, and the live table would show that connection's rule as unknown with
// its record already in the history, so it's asked for again (A-803). The helper makes a record and
// joins it in the same tick, and its frames come in order, so an answer has every connection whose
// record came before it.
func (h *connHelper) joined() *Joins {
	h.jmu.Lock()
	defer h.jmu.Unlock()
	h.c.mu.Lock()
	seq := h.c.seq
	h.c.mu.Unlock()
	h.mu.Lock()
	if time.Since(h.joinedAt) < joinKeep && h.joins != nil && h.joinsSeq == seq {
		j := h.joins
		h.mu.Unlock()
		return j
	}
	h.mu.Unlock()
	select {
	case <-h.joinCh: // a stale answer
	default:
	}
	h.joinWait.Store(true)
	defer h.joinWait.Store(false)
	if !h.send('J', nil) {
		return nil // no helper to ask, as while it's started again: nothing joined, at once
	}
	select {
	case j := <-h.joinCh:
		at := time.Now()
		h.mu.Lock()
		h.joins, h.joinedAt, h.joinsSeq = j, at, seq
		h.mu.Unlock()
		// The table is for the next second's questions and then released, not held until the next
		// one: it is most of the core's heap at 80,000 connections (A-867).
		time.AfterFunc(joinKeep, func() {
			h.mu.Lock()
			if h.joinedAt.Equal(at) {
				h.joins = nil
			}
			h.mu.Unlock()
		})
		return j
	case <-time.After(2 * time.Second):
		return nil
	}
}

// helperLines is a tick's lines from the helper: written to the file as they are, and kept for the
// history, read as records only when asked for.
func (c *ConnLog) helperLines(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ends = c.ends[:0]
	var batch [][]byte
	for at := 0; ; {
		j := bytes.IndexByte(b[at:], '\n')
		if j < 0 {
			break
		}
		line := b[at : at+j]
		if s, ok := lineSequence(line); ok {
			c.seq = max(c.seq, s)
			delete(c.held, s) // a denied attempt's last word
		}
		c.lines = append(c.lines, line)
		batch = append(batch, line)
		at += j + 1
		c.ends = append(c.ends, at)
	}
	// The History's live tail is handed the batch (A-4805); it never waits.
	c.notifyFollowers(batch)
	if len(c.lines) > ringSize+ringSize/8 {
		c.lines = slices.Delete(c.lines, 0, len(c.lines)-ringSize)
	}
	if len(c.ends) == 0 || !c.openLocked(len(c.ends)) {
		return
	}
	c.writeLocked(b)
}

// helperHeld is the denied attempts the helper holds that are new or counted again: in the history
// now, as the helper numbered them, and replaced by their lines for the file when those come (A-803).
func (c *ConnLog) helperHeld(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var batch [][]byte
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		s, ok := lineSequence(line)
		if !ok {
			continue
		}
		if c.held == nil {
			c.held = map[uint64][]byte{}
		}
		if _, have := c.held[s]; !have && len(c.held) >= maxHeld {
			c.heldRefused++
			continue
		}
		c.held[s] = line
		c.seq = max(c.seq, s)
		batch = append(batch, line)
	}
	c.notifyFollowers(batch)
}

// lineSequence reads a line's sequence number, which every line starts with.
func lineSequence(l []byte) (uint64, bool) {
	const p = `{"sequence":`
	if !bytes.HasPrefix(l, []byte(p)) {
		return 0, false
	}
	l = l[len(p):]
	n := 0
	for n < len(l) && l[n] >= '0' && l[n] <= '9' {
		n++
	}
	v, err := strconv.ParseUint(string(l[:n]), 10, 64)
	return v, err == nil
}

// lineTime reads a line's time, which follows its sequence number.
func lineTime(l []byte) string {
	const p = `,"time":"`
	i := bytes.Index(l, []byte(p))
	if i < 0 {
		return ""
	}
	l = l[i+len(p):]
	if j := bytes.IndexByte(l, '"'); j >= 0 {
		return string(l[:j])
	}
	return ""
}

// helperRecords is the history as records: what was loaded from disk, then the helper's lines after
// since and the denied attempts it holds, each read only now, in the order they were numbered: a
// denied attempt's line comes when its count is done, numbered when it began. Called with c.mu held.
func (c *ConnLog) helperRecords(since uint64) []*Record {
	out := slices.Clone(c.ring)
	read := func(l []byte) {
		if s, ok := lineSequence(l); !ok || s <= since {
			return
		}
		r := &Record{}
		if json.Unmarshal(l, r) == nil {
			out = append(out, r)
		}
	}
	for _, l := range c.lines {
		read(l)
	}
	for _, l := range c.held {
		read(l)
	}
	slices.SortStableFunc(out, func(a, b *Record) int { return cmp.Compare(a.Sequence, b.Sequence) })
	return out
}

// readFrame reads n bytes in chunks as they arrive, so memory follows what the helper has sent and
// not what its header says. A short read is an error, as io.ReadFull gives.
func readFrame(r io.Reader, n int64) ([]byte, error) {
	const chunk = 1 << 20
	buf := make([]byte, 0, min(n, chunk))
	for int64(len(buf)) < n {
		step := min(n-int64(len(buf)), chunk)
		old := len(buf)
		buf = append(buf, make([]byte, step)...)
		if _, err := io.ReadFull(r, buf[old:]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}
