package commit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon/logging"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

// The status push (A-4720, A-4730 to A-4739): a window subscribes on its page's event socket to the REST reads it
// shows, and the core sends what changed instead of the page asking again and again.
//
// Each watched read is a watcher, keyed by the read (path and query) and the rights it is made with. A watcher is
// computed once per its interval (the smallest its subscribers ask for, a second at the least) however many
// sockets, sessions and windows watch it, by the same code a REST GET of it runs, as an actor with those rights:
// what a subscriber is sent is what the REST read would answer it, refusals, withheld rows and all. A changed answer
// is diffed against the last once (pushdiff.go) and the patch encoded once; each subscriber is sent it, or the whole
// answer when it has not had the one before. A watcher with no subscribers is gone, so nothing is computed for
// nobody.
//
// A socket's sends are its own: each subscription holds at most one thing to send (a patch, or "the whole answer
// now"), so a page that reads slowly is sent the latest answer whole when it catches up, and the registry never
// waits for it. Rights are read again after every commit; a subscription whose rights changed moves to the watcher
// of its new rights (and is ended, with the REST read's refusal, when they no longer read the path).
//
// The log tail (kind "log") is a follow of logd shared by every subscriber of the same filter: new lines are sent in
// batches four times a second, a container's lines left out for a subscriber who may not read them as the REST read
// leaves them, and a burst past what a batch holds is cut to its newest lines with the count of those skipped.

const (
	pushTick = time.Second
	// MaxPushSubsPerSocket and MaxPushSubsPerSession bound what one page holds; MaxPushWatchers and MaxPushFollows
	// what the box computes and follows for everyone.
	MaxPushSubsPerSocket  = 64
	MaxPushSubsPerSession = 128
	MaxPushWatchers       = 256
	MaxPushFollows        = 16
	// maxPushDoc is the largest answer pushed; a larger one is refused, and the page reads it instead.
	maxPushDoc = 4 << 20
	// pushComputeTimeout bounds one computation, so one stuck read does not hold the others for long.
	pushComputeTimeout = 10 * time.Second
	// maxPushEvery is the slowest interval a subscription may ask for.
	maxPushEvery  = 60
	logFlushEvery = 250 * time.Millisecond
	// logBurst is the most lines one subscription is sent in a batch: past it the oldest are skipped and counted.
	logBurst = 500
	// logBufMax is the most lines a follow holds between batches.
	logBufMax = 2 * logBurst
)

// PushReader answers a REST GET of path with its query as the actor: the status and the body, as the API would.
type PushReader func(ctx context.Context, a Actor, path, query string) (int, []byte)

// LogFollowFunc follows logd for the entries a filter matches, as logd.Client.Follow does.
type LogFollowFunc func(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error

// PushReq is one subscription a page asks for.
type PushReq struct {
	ID    string
	Kind  string // "status", "log" or "history"
	Path  string // the REST path after /rest, as the page asks it
	Query string // canonical (url.Values.Encode)
	Every int    // seconds; 0 is 1
	// Filter is a log subscription's filter, its query read by the API.
	Filter logd.Filter
}

// PushReg is the hub's subscription registry. Hub.Push makes it.
type PushReg struct {
	h      *Hub
	mu     sync.Mutex
	read   PushReader
	follow LogFollowFunc
	socks  map[*HubSock]*PushSock
	// watchers by rights key, NUL, path, "?", query.
	watchers map[string]*watcher
	follows  map[string]*logFollow
	// hists are the History's live tails, one per filter (pushhistory.go).
	hists     map[string]*histFollow
	recFollow RecordFollowFunc
	wake      chan struct{}
	stop      chan struct{}
	stopped   bool
	loopOn    bool
	// manual: no loop of its own; the tests call Tick.
	manual  bool
	lastRev int
	now     func() time.Time
	// rightsOf is the actor a socket's subscriptions are computed for now; tests may replace it.
	rightsOf func(*HubSock) Actor
	// Computes counts the reads made, for the tests.
	Computes atomic.Int64
}

type watcher struct {
	key, rkey, path, query string
	actor                  Actor
	subs                   map[*pushSub]struct{}
	next                   time.Time
	computing              bool
	gone                   bool
	gen                    int64
	ok                     bool
	doc                    pushDoc
	full                   []byte
	patch                  []byte
	at                     time.Time
	status                 int
	errBody                []byte
	final                  bool
}

type logFollow struct {
	key     string
	filter  logd.Filter
	subs    map[*pushSub]struct{}
	cancel  context.CancelFunc
	buf     []logLine
	dropped uint64
}

type logLine struct {
	raw   json.RawMessage
	topic string
}

type pendKind int

const (
	pendNone pendKind = iota
	pendPatch
	pendFull
)

type pushSub struct {
	ps      *PushSock
	id      string
	kind    string
	every   time.Duration
	w       *watcher
	lastGen int64
	pending pendKind
	pendGen int64
	n       int64
	// A log subscription's lines to send, what was skipped and left out, and a notice (live, or an error).
	f        *logFollow
	h        *histFollow
	actor    Actor
	rows     []json.RawMessage
	skipped  uint64
	withheld int
	notice   []byte
	ended    bool
}

// PushSock is one event socket's subscriptions.
type PushSock struct {
	r    *PushReg
	sock *HubSock
	subs map[string]*pushSub
	kick chan struct{}
	// out holds frames for the socket that are not a subscription's latest: refusals of a subscribe.
	out [][]byte
}

// Push is the hub's subscription registry, made on first use. reader computes a status read and follow follows
// the log (nil: log subscriptions are refused, and the page reads the log instead).
func (h *Hub) Push() *PushReg {
	h.pushOnce.Do(func() {
		h.push = &PushReg{h: h, socks: map[*HubSock]*PushSock{}, watchers: map[string]*watcher{}, follows: map[string]*logFollow{},
			hists: map[string]*histFollow{}, wake: make(chan struct{}, 1), stop: make(chan struct{}), now: time.Now}
		h.push.rightsOf = func(s *HubSock) Actor {
			h.mu.Lock()
			defer h.mu.Unlock()
			return s.now()
		}
		if h.e != nil {
			h.push.follow = h.e.logFollow()
			h.push.recFollow = h.e.recordFollow()
		}
	})
	return h.push
}

// SetReader sets how a status read is computed: the API's own GET (api.Server.PushRead).
func (r *PushReg) SetReader(read PushReader) {
	r.mu.Lock()
	r.read = read
	r.mu.Unlock()
}

// SetFollow sets how the log is followed; tests give their own.
func (r *PushReg) SetFollow(f LogFollowFunc) {
	r.mu.Lock()
	r.follow = f
	r.mu.Unlock()
}

// Manual stops the registry running by itself: the tests call Tick.
func (r *PushReg) Manual() {
	r.mu.Lock()
	r.manual = true
	r.mu.Unlock()
}

// SetClock replaces the clock, for the tests.
func (r *PushReg) SetClock(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
}

// CanFollow says whether log subscriptions are served.
func (r *PushReg) CanFollow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.follow != nil
}

// Stats is what the registry holds now: watchers, follows and subscriptions.
func (r *PushReg) Stats() (watchers, follows, subs int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ps := range r.socks {
		subs += len(ps.subs)
	}
	return len(r.watchers), len(r.follows) + len(r.hists), subs
}

func (r *PushReg) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.stopped {
		r.stopped = true
		close(r.stop)
	}
	for _, f := range r.follows {
		f.cancel()
	}
	for _, h := range r.hists {
		h.cancel()
	}
}

// Attach gives a socket its subscriptions. The API calls Close when the socket goes.
func (r *PushReg) Attach(s *HubSock) *PushSock {
	r.mu.Lock()
	defer r.mu.Unlock()
	ps := &PushSock{r: r, sock: s, subs: map[string]*pushSub{}, kick: make(chan struct{}, 1)}
	r.socks[s] = ps
	return ps
}

// Kick is signalled when the socket has frames to send: Take them.
func (ps *PushSock) Kick() <-chan struct{} { return ps.kick }

func (ps *PushSock) signal() {
	select {
	case ps.kick <- struct{}{}:
	default:
	}
}

// Close ends every subscription of the socket.
func (ps *PushSock) Close() {
	r := ps.r
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range ps.subs {
		r.dropLocked(ps, id)
	}
	delete(r.socks, ps.sock)
}

func clampEvery(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	if n > maxPushEvery {
		n = maxPushEvery
	}
	return time.Duration(n) * pushTick
}

// pushRightsKey names the rights an actor reads with: two actors with the same key are answered the same by every
// read that can be pushed. Session users are named by their group and what the running config makes of it (its
// rules and permissions), so the users of one group share a computation; anyone else by their own name. The
// permissions are in the key too, as a log's container lines follow one (backup-secrets).
func pushRightsKey(a Actor, cfg *schema.Config) string {
	var perms []string
	for p, on := range a.Perms {
		if on {
			perms = append(perms, string(p))
		}
	}
	sort.Strings(perms)
	base := "u:" + a.User
	if a.Group != "" && a.User != "root" {
		base = "g:" + a.Group
		if cfg != nil {
			if g, ok := auth.Resolve(cfg, a.Group); ok {
				b, _ := json.Marshal(g)
				sum := sha256.Sum256(b)
				base += ":" + hex.EncodeToString(sum[:8])
			} else {
				base += ":none"
			}
		}
	}
	return base + "|" + strings.Join(perms, ",") + "|" + strconv.FormatBool(a.Allow == nil)
}

func (r *PushReg) running() (int, *schema.Config) {
	if r.h == nil || r.h.e == nil {
		return 0, nil
	}
	return r.h.e.Running()
}

// sessionSubs counts a session's subscriptions over all its sockets (a socket with no session: its user's).
func (r *PushReg) sessionSubsLocked(a Actor) int {
	n := 0
	for s, ps := range r.socks {
		if a.Session != "" && s.actor.Session == a.Session || a.Session == "" && s.actor.Session == "" && s.actor.User == a.User {
			n += len(ps.subs)
		}
	}
	return n
}

// refusal is a frame refusing a subscription, with a code and words.
func refusal(kind, id, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "id": id, "ended": true, "error": map[string]any{"status": 429, "code": code, "message": msg}})
	return b
}

// Refuse queues a frame refusing a subscription the API would not take (a path that can't be pushed).
func (ps *PushSock) Refuse(kind, id string, status int, code, msg string) {
	b, _ := json.Marshal(map[string]any{"type": kind, "id": id, "ended": true, "error": map[string]any{"status": status, "code": code, "message": msg}})
	ps.r.mu.Lock()
	ps.out = append(ps.out, b)
	ps.r.mu.Unlock()
	ps.signal()
}

// Subscribe adds a subscription, or changes the interval of one the socket already has under the same id and read.
// A log subscription is checked first by its REST read, as its actor: a refusal is sent, and nothing followed.
func (ps *PushSock) Subscribe(req PushReq) {
	r := ps.r
	kind := req.Kind
	if kind == "" {
		kind = "status"
	}
	a := r.rightsOf(ps.sock)
	if kind == "history" {
		ps.subscribeHistory(req, a)
		return
	}
	if kind == "log" {
		r.mu.Lock()
		read, follow := r.read, r.follow
		r.mu.Unlock()
		if follow == nil || read == nil {
			ps.Refuse("log", req.ID, 501, "E-EVENTS-4", "the log can't be followed on this box's socket: the page reads it instead")
			return
		}
		// The REST read decides whether this actor may read this log, and that the filter is good (A-4735).
		q := req.Query
		if q != "" {
			q += "&"
		}
		ctx, cancel := context.WithTimeout(context.Background(), pushComputeTimeout)
		st, body := read(ctx, a, "/log", q+"limit=1")
		cancel()
		if st != 200 {
			ps.sendError("log", req.ID, st, body)
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := ps.subs[req.ID]; ok {
		if old.kind == kind && kind == "status" && old.w != nil && old.w.path == req.Path && old.w.query == req.Query {
			old.every = clampEvery(req.Every)
			r.retimeLocked(old.w)
			return
		}
		r.dropLocked(ps, req.ID)
	}
	if len(ps.subs) >= MaxPushSubsPerSocket {
		ps.out = append(ps.out, refusal(kind, req.ID, "E-EVENTS-3", "this page's socket already has the most live reads it may hold; the window reads by itself instead"))
		ps.signal()
		return
	}
	if r.sessionSubsLocked(ps.sock.actor) >= MaxPushSubsPerSession {
		ps.out = append(ps.out, refusal(kind, req.ID, "E-EVENTS-3", "this session already has the most live reads it may hold; the window reads by itself instead"))
		ps.signal()
		return
	}
	sub := &pushSub{ps: ps, id: req.ID, kind: kind, every: clampEvery(req.Every), lastGen: -1, actor: a}
	if kind == "log" {
		fl := req.Filter
		fl.Since, fl.Until, fl.After, fl.Limit = time.Time{}, time.Time{}, 0, 0
		kb, _ := json.Marshal(fl)
		key := string(kb)
		f := r.follows[key]
		if f == nil {
			if len(r.follows) >= MaxPushFollows {
				ps.out = append(ps.out, refusal(kind, req.ID, "E-EVENTS-3", "the box already follows the most logs it does for live tails; the window reads by itself instead"))
				ps.signal()
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			f = &logFollow{key: key, filter: fl, subs: map[*pushSub]struct{}{}, cancel: cancel}
			r.follows[key] = f
			go r.runFollow(ctx, f, r.follow)
		} else {
			// Joining a follow under way: it is live now.
			sub.notice = []byte(`"live":true`)
		}
		f.subs[sub] = struct{}{}
		sub.f = f
		ps.subs[req.ID] = sub
		r.ensureLoopLocked()
		ps.signal()
		return
	}
	_, cfg := r.running()
	r.attachLocked(sub, a, pushRightsKey(a, cfg), req.Path, req.Query)
	ps.subs[req.ID] = sub
}

// sendError queues a REST refusal as the end of a subscription.
func (ps *PushSock) sendError(kind, id string, st int, body []byte) {
	ps.r.mu.Lock()
	ps.out = append(ps.out, errFrame(kind, id, 0, st, body, true))
	ps.r.mu.Unlock()
	ps.signal()
}

// attachLocked puts a subscription on the watcher of its rights and read, made if there is none. When it fails
// (too many watchers) the subscription is refused.
func (r *PushReg) attachLocked(sub *pushSub, a Actor, rkey, path, query string) bool {
	key := rkey + "\x00" + path + "?" + query
	w := r.watchers[key]
	if w == nil {
		if len(r.watchers) >= MaxPushWatchers {
			sub.ps.out = append(sub.ps.out, refusal("status", sub.id, "E-EVENTS-3", "the box already computes the most live reads it does; the window reads by itself instead"))
			sub.ended = true
			sub.ps.signal()
			return false
		}
		w = &watcher{key: key, rkey: rkey, path: path, query: query, actor: a, subs: map[*pushSub]struct{}{}, next: r.now()}
		r.watchers[key] = w
	}
	w.subs[sub] = struct{}{}
	sub.w = w
	sub.lastGen = -1
	if w.gen > 0 {
		// It has an answer: the new subscriber is sent it whole now.
		sub.pending = pendFull
		sub.ps.signal()
	}
	r.retimeLocked(w)
	r.ensureLoopLocked()
	return true
}

// retimeLocked makes a watcher's next computation no later than its fastest subscriber wants.
func (r *PushReg) retimeLocked(w *watcher) {
	every := w.every()
	if limit := r.now().Add(every); w.next.After(limit) {
		w.next = limit
	}
	r.wakeLocked()
}

func (w *watcher) every() time.Duration {
	e := time.Duration(maxPushEvery) * pushTick
	for s := range w.subs {
		e = min(e, s.every)
	}
	return e
}

func (r *PushReg) wakeLocked() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Unsubscribe ends subscriptions; an id the socket does not have is nothing.
func (ps *PushSock) Unsubscribe(ids []string) {
	ps.r.mu.Lock()
	defer ps.r.mu.Unlock()
	for _, id := range ids {
		ps.r.dropLocked(ps, id)
	}
}

// Resync sends subscriptions their whole answer again: what a page does that saw a gap in a subscription's numbers.
func (ps *PushSock) Resync(ids []string) {
	ps.r.mu.Lock()
	defer ps.r.mu.Unlock()
	for _, id := range ids {
		if s, ok := ps.subs[id]; ok && s.kind == "status" {
			s.pending = pendFull
		}
	}
	ps.signal()
}

func (r *PushReg) dropLocked(ps *PushSock, id string) {
	s, ok := ps.subs[id]
	if !ok {
		return
	}
	delete(ps.subs, id)
	if s.w != nil {
		r.detachLocked(s)
	}
	if s.f != nil {
		delete(s.f.subs, s)
		if len(s.f.subs) == 0 {
			s.f.cancel()
			delete(r.follows, s.f.key)
		}
	}
	if s.h != nil {
		delete(s.h.subs, s)
		if len(s.h.subs) == 0 {
			s.h.cancel()
			delete(r.hists, s.h.key)
		}
	}
}

func (r *PushReg) detachLocked(s *pushSub) {
	w := s.w
	delete(w.subs, s)
	if len(w.subs) == 0 && !w.final {
		// The last subscriber went: the watcher goes, and nothing is computed for it (A-4732).
		w.gone = true
		if r.watchers[w.key] == w {
			delete(r.watchers, w.key)
		}
	}
}

func (r *PushReg) ensureLoopLocked() {
	if r.loopOn || r.stopped || r.manual {
		r.wakeLocked()
		return
	}
	r.loopOn = true
	go r.loop()
}

func (r *PushReg) loop() {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		r.mu.Lock()
		if len(r.watchers) == 0 && len(r.follows) == 0 && len(r.hists) == 0 || r.stopped {
			r.loopOn = false
			r.mu.Unlock()
			return
		}
		wait := time.Duration(maxPushEvery) * pushTick
		now := r.now()
		for _, w := range r.watchers {
			if !w.computing {
				wait = min(wait, w.next.Sub(now))
			}
		}
		if len(r.follows) > 0 || len(r.hists) > 0 {
			wait = min(wait, logFlushEvery)
		}
		r.mu.Unlock()
		if wait > 0 {
			t.Reset(wait)
			select {
			case <-t.C:
			case <-r.wake:
				if !t.Stop() {
					<-t.C
				}
			case <-r.stop:
				return
			}
		}
		r.rekey()
		r.computeDue()
		r.flushLogs()
		r.flushHistory()
	}
}

// Tick computes what is due and sends the log batches now, for the tests.
func (r *PushReg) Tick() {
	r.rekey()
	r.computeDue()
	r.flushLogs()
	r.flushHistory()
}

// rekey moves each subscription to the watcher of its rights now, after a commit changed the running config (or
// when forced). A subscription whose rights no longer read its path is ended by its new watcher's refusal.
func (r *PushReg) rekey() {
	rev, cfg := r.running()
	r.mu.Lock()
	if rev == r.lastRev {
		r.mu.Unlock()
		return
	}
	r.lastRev = rev
	socks := make([]*PushSock, 0, len(r.socks))
	for _, ps := range r.socks {
		socks = append(socks, ps)
	}
	r.mu.Unlock()
	// Rights are read outside the registry's lock: the hub's lock is taken for them.
	type move struct {
		s *pushSub
		a Actor
	}
	var moves []move
	rights := map[*PushSock]Actor{}
	for _, ps := range socks {
		rights[ps] = r.rightsOf(ps.sock)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ps := range socks {
		a := rights[ps]
		for _, s := range ps.subs {
			s.actor = a
			if s.kind == "history" {
				if !a.Can(PermRead) || !a.CanRead(fwschema.HistoryPath) {
					s.notice = append([]byte(`"error":`), errObj(403, errBody(403, "E-PERM", "this user's group doesn't allow reading "+fwschema.HistoryPath))...)
					s.ended = true
					ps.signal()
				}
				continue
			}
			if s.kind == "log" {
				if !a.Can(PermRead) || !a.CanRead(system.LogPath) {
					s.notice = append([]byte(`"error":`), errObj(403, errBody(403, "E-PERM", "this user's group doesn't allow reading "+system.LogPath))...)
					s.ended = true
					ps.signal()
				}
				continue
			}
			if s.w != nil && pushRightsKey(a, cfg) != s.w.rkey {
				moves = append(moves, move{s, a})
			}
		}
	}
	for _, m := range moves {
		r.detachLocked(m.s)
		r.attachLocked(m.s, m.a, pushRightsKey(m.a, cfg), m.s.w.path, m.s.w.query)
		m.s.pending = pendFull
	}
}

// ForceRekey makes the next pass read every socket's rights again, for the tests.
func (r *PushReg) ForceRekey() {
	r.mu.Lock()
	r.lastRev = -1
	r.mu.Unlock()
}

// computeDue computes each watcher that is due, one after another, each once whatever its subscribers number.
func (r *PushReg) computeDue() {
	r.mu.Lock()
	now := r.now()
	read := r.read
	var due []*watcher
	for _, w := range r.watchers {
		if !w.computing && !w.final && !now.Before(w.next) {
			w.computing = true
			due = append(due, w)
		}
	}
	r.mu.Unlock()
	if read == nil {
		r.mu.Lock()
		for _, w := range due {
			w.computing = false
			w.next = now.Add(w.every())
		}
		r.mu.Unlock()
		return
	}
	sort.Slice(due, func(i, j int) bool { return due[i].key < due[j].key })
	for _, w := range due {
		ctx, cancel := context.WithTimeout(context.Background(), pushComputeTimeout)
		st, body := read(ctx, w.actor, w.path, w.query)
		cancel()
		r.Computes.Add(1)
		r.publish(w, st, body, now)
	}
}

// finalStatus is whether a refusal ends a subscription: the read is not allowed or not there, so asking again
// would answer the same. Anything else (the box busy, a daemon not answering) is sent and tried again.
func finalStatus(st int) bool {
	return st == 400 || st == 401 || st == 403 || st == 404 || st == 405 || st == 413
}

func (r *PushReg) publish(w *watcher, st int, body []byte, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w.computing = false
	w.next = at.Add(w.every())
	if w.gone {
		return
	}
	if st == 200 && len(body) > maxPushDoc {
		st, body = 413, errBody(413, "E-EVENTS-4", "this answer is too large to push: the window reads it by itself instead")
	}
	// The API indents its answers for people; a frame carries them compact.
	if json.Valid(body) {
		var c bytes.Buffer
		if json.Compact(&c, body) == nil {
			body = c.Bytes()
		}
	}
	var doc pushDoc
	if st == 200 {
		var err error
		if doc, err = parsePushDoc(body); err != nil {
			st, body = 500, errBody(500, "E-EVENTS-4", "the answer could not be read: "+err.Error())
		}
	}
	if st != 200 {
		final := finalStatus(st)
		if w.ok || w.gen == 0 || w.status != st || string(w.errBody) != string(body) || final {
			w.gen++
			w.ok, w.status, w.errBody, w.doc, w.full, w.patch, w.at = false, st, body, nil, nil, nil, at
			w.final = final
			for s := range w.subs {
				r.markLocked(s)
			}
		}
		if final {
			// Ended for every subscriber: they are sent the refusal, and the watcher is gone.
			delete(r.watchers, w.key)
			for s := range w.subs {
				s.ended = true
			}
		}
		return
	}
	if w.ok {
		patch, changed, fullOnly := pushDiff(w.doc, doc)
		if !changed {
			return
		}
		w.patch = nil
		if !fullOnly {
			w.patch, _ = json.Marshal(patch)
		}
	} else {
		w.patch = nil
	}
	w.gen++
	w.ok, w.doc, w.full, w.at, w.status, w.errBody = true, doc, body, at, 200, nil
	for s := range w.subs {
		r.markLocked(s)
	}
}

// markLocked tells a subscriber its watcher has a new answer: the patch when it has the one before and nothing
// waiting, else the whole answer (which collapses anything that was waiting).
func (r *PushReg) markLocked(s *pushSub) {
	w := s.w
	if w.patch != nil && s.pending == pendNone && s.lastGen == w.gen-1 {
		s.pending, s.pendGen = pendPatch, w.gen
	} else {
		s.pending = pendFull
	}
	s.ps.signal()
}

// Take is what the socket has to send now, each frame a JSON text.
func (ps *PushSock) Take() [][]byte {
	r := ps.r
	r.mu.Lock()
	defer r.mu.Unlock()
	out := ps.out
	ps.out = nil
	ids := make([]string, 0, len(ps.subs))
	for id := range ps.subs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := ps.subs[id]
		if s.kind == "log" || s.kind == "history" {
			out = append(out, s.takeLog()...)
		} else if f := s.takeStatus(); f != nil {
			out = append(out, f)
		}
		if s.ended && s.pending == pendNone && len(s.rows) == 0 && s.notice == nil {
			r.dropLocked(ps, id)
		}
	}
	return out
}

func (s *pushSub) head(kind string) []byte {
	s.n++
	idb, _ := json.Marshal(s.id)
	b := make([]byte, 0, 128)
	b = append(b, `{"type":"`...)
	b = append(b, kind...)
	b = append(b, `","id":`...)
	b = append(b, idb...)
	b = append(b, `,"n":`...)
	b = strconv.AppendInt(b, s.n, 10)
	return b
}

func (s *pushSub) takeStatus() []byte {
	w := s.w
	if s.pending == pendNone || w == nil || w.gen == 0 {
		return nil
	}
	b := s.head("status")
	b = append(b, `,"gen":`...)
	b = strconv.AppendInt(b, w.gen, 10)
	b = append(b, `,"at":"`...)
	b = append(b, schema.FormatTime(w.at.UTC())...)
	b = append(b, '"')
	switch {
	case !w.ok:
		b = append(b, `,"error":`...)
		b = append(b, errObj(w.status, w.errBody)...)
		if w.final {
			b = append(b, `,"ended":true`...)
			s.ended = true
		}
	case s.pending == pendPatch && s.pendGen == w.gen && w.patch != nil && s.lastGen == w.gen-1:
		b = append(b, `,"patch":`...)
		b = append(b, w.patch...)
	default:
		b = append(b, `,"full":`...)
		b = append(b, w.full...)
	}
	b = append(b, '}')
	s.lastGen = w.gen
	s.pending = pendNone
	return b
}

func (s *pushSub) takeLog() [][]byte {
	var out [][]byte
	if s.notice != nil {
		b := s.head(s.kind)
		b = append(b, ',')
		b = append(b, s.notice...)
		if s.ended {
			b = append(b, `,"ended":true`...)
		}
		b = append(b, '}')
		out = append(out, b)
		s.notice = nil
		if s.ended {
			s.rows = nil
			return out
		}
	}
	if len(s.rows) == 0 && s.skipped == 0 && s.withheld == 0 {
		return out
	}
	b := s.head(s.kind)
	b = append(b, `,"rows":[`...)
	for i, row := range s.rows {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, row...)
	}
	b = append(b, ']')
	if s.skipped > 0 {
		b = append(b, `,"skipped":`...)
		b = strconv.AppendUint(b, s.skipped, 10)
	}
	if s.withheld > 0 {
		b = append(b, `,"withheld":`...)
		b = strconv.AppendInt(b, int64(s.withheld), 10)
	}
	b = append(b, '}')
	s.rows, s.skipped, s.withheld = nil, 0, 0
	return append(out, b)
}

// errObj is a refusal as a frame carries it: its status and the API's problem document.
func errObj(st int, body []byte) []byte {
	b := []byte(`{"status":`)
	b = strconv.AppendInt(b, int64(st), 10)
	if json.Valid(body) && len(body) > 0 {
		b = append(b, `,"problem":`...)
		b = append(b, body...)
	} else {
		m, _ := json.Marshal(string(body))
		b = append(b, `,"message":`...)
		b = append(b, m...)
	}
	return append(b, '}')
}

func errFrame(kind, id string, n int64, st int, body []byte, ended bool) []byte {
	s := &pushSub{id: id, n: n}
	b := s.head(kind)
	b = append(b, `,"error":`...)
	b = append(b, errObj(st, body)...)
	if ended {
		b = append(b, `,"ended":true`...)
	}
	return append(b, '}')
}

// errBody is a problem document of the core's own, in the API's form.
func errBody(st int, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"problems": []map[string]any{{"severity": "error", "code": code, "rule": "events", "message": msg}}})
	_ = st
	return b
}

// logFollow: one follow of logd per filter, for every subscriber of it (A-4736).

func (r *PushReg) runFollow(ctx context.Context, f *logFollow, follow LogFollowFunc) {
	wait := time.Second
	for ctx.Err() == nil {
		start := r.clock().Add(-time.Second)
		fl := f.filter
		// From a second before now, as logd sends what it holds of the filter before the live lines: a line logged
		// while the follow was being set up is not lost; a page drops a line it already has, by id.
		fl.Since, fl.Limit = start, logBurst
		r.notice(f, []byte(`"live":true`))
		began := r.clock()
		err := follow(ctx, fl, func(e logd.Entry) { r.addLog(f, e) }, func(n uint64) { r.addLost(f, n) })
		if ctx.Err() != nil {
			return
		}
		msg := "the log's follow ended"
		if err != nil {
			msg += ": " + err.Error()
		}
		r.notice(f, append([]byte(`"error":`), errObj(503, errBody(503, "E-LOG-9", msg))...))
		if r.clock().Sub(began) > time.Minute {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, 30*time.Second)
	}
}

func (r *PushReg) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now()
}

func (r *PushReg) notice(f *logFollow, n []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range f.subs {
		s.notice = n
		s.ps.signal()
	}
}

func (r *PushReg) addLog(f *logFollow, e logd.Entry) {
	row := logging.Row(e)
	if r.h != nil && r.h.e != nil {
		r.h.e.checkViewRows(system.LogPath, []map[string]any{row})
	}
	raw, _ := json.Marshal(row)
	r.mu.Lock()
	defer r.mu.Unlock()
	f.buf = append(f.buf, logLine{raw: raw, topic: e.Topic})
	if len(f.buf) > logBufMax {
		n := len(f.buf) - logBufMax
		f.buf = slices.Delete(f.buf, 0, n)
		f.dropped += uint64(n)
	}
}

func (r *PushReg) addLost(f *logFollow, n uint64) {
	r.mu.Lock()
	f.dropped += n
	r.mu.Unlock()
}

// flushLogs hands each follow's new lines to its subscribers, as each may read them.
func (r *PushReg) flushLogs() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.follows {
		if len(f.buf) == 0 && f.dropped == 0 {
			continue
		}
		for s := range f.subs {
			if s.ended {
				continue
			}
			secrets := s.actor.Can(PermSecrets) || s.actor.Via == "system"
			for _, l := range f.buf {
				if !secrets && slices.Contains(WithheldTopics, l.topic) {
					s.withheld++
					continue
				}
				s.rows = append(s.rows, l.raw)
			}
			s.skipped += f.dropped
			if len(s.rows) > logBurst {
				n := len(s.rows) - logBurst
				s.rows = slices.Delete(s.rows, 0, n)
				s.skipped += uint64(n)
			}
			s.ps.signal()
		}
		f.buf, f.dropped = nil, 0
	}
}
