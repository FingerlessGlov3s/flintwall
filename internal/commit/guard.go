package commit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/store"
)

const (
	guardFile   = "guard.json"
	journalFile = "journal.json"
	alarmFile   = "alarms.json"
)

// guardState is on disk whenever a guard is held, so a crash or power cut with one
// held can be resolved at boot before anything else is applied.
type guardState struct {
	Safe    *safeGuard    `json:"safe,omitempty"`
	Confirm *confirmGuard `json:"confirm,omitempty"`
}

type safeGuard struct {
	OwnerSession string     `json:"owner-session"`
	OwnerUser    string     `json:"owner-user"`
	Via          string     `json:"via,omitempty"`
	Since        time.Time  `json:"since"`
	Checkpoint   int        `json:"checkpoint"`
	GraceMillis  int64      `json:"grace-ms"`
	Deadline     *time.Time `json:"deadline,omitempty"` // for surfaces that can't detect a lost session
	// TimeoutMillis is a timer's length, which a heartbeat from the owner starts again: on a
	// serial console, each key pressed proves the console path still works (A-140).
	TimeoutMillis int64 `json:"timeout-ms,omitempty"`
	// RevertFailed marks a guard whose revert didn't work. It stays on disk so the next
	// boot tries the checkpoint again, instead of applying what it was meant to undo.
	// Nothing retries meanwhile, and it holds nothing back: the box is in its failsafe
	// state, and an operator's commit is the way out.
	RevertFailed bool `json:"revert-failed,omitempty"`
	// due is when Deadline falls on the engine's elapsed clock, set when the timer is armed, so a
	// wall clock stepped meanwhile neither delays nor hastens the revert (A-2931). A
	// guard read from disk has none and is judged by Deadline; Boot reverts such a guard anyway.
	due dueTime
}

type confirmGuard struct {
	Rev      int       `json:"rev"`
	Previous int       `json:"previous"`
	Deadline time.Time `json:"deadline"`
	User     string    `json:"user"`
	Session  string    `json:"session,omitempty"`
	// RevertFailed is the same as on safeGuard.
	RevertFailed bool    `json:"revert-failed,omitempty"`
	due          dueTime // as on safeGuard
}

// dueTime is a deadline on the engine's elapsed clock, which doesn't step.
type dueTime struct {
	at  time.Duration
	set bool
}

// dueAfter is a deadline d from now on the elapsed clock.
func (e *Engine) dueAfter(d time.Duration) dueTime { return dueTime{at: e.elapsed() + d, set: true} }

// passed says whether a deadline has come: by the elapsed clock if it was armed in this
// process, else by the wall-clock time it was stored with.
func (e *Engine) passed(d dueTime, wall, now time.Time) bool {
	if d.set {
		return e.elapsed() >= d.at
	}
	return !now.Before(wall)
}

// shown is the wall-clock time a deadline falls at, read now. The stored time moves with the
// wall clock's steps; this follows the clock the revert runs on.
func (e *Engine) shown(d dueTime, wall time.Time) time.Time {
	if d.set {
		return e.now().UTC().Add(d.at - e.elapsed())
	}
	return wall
}

// markSeenLocked records a sign of life from the safe-mode owner, with guardMu held.
func (e *Engine) markSeenLocked() {
	e.lastSeen = e.now()
	e.seenAt, e.seen = e.elapsed(), true
}

// lostLocked says whether the owner has been silent for longer than grace, with guardMu held.
func (e *Engine) lostLocked(grace time.Duration) bool {
	return e.attached == 0 && (!e.seen || e.elapsed()-e.seenAt > grace)
}

// Session is one logged-in connection or client. Sessions live in memory, as a
// session can't outlive the daemon: safe mode reverts on restart anyway.
type Session struct {
	ID     string `json:"id"`
	User   string `json:"user"`
	Group  string `json:"group,omitempty"`
	Via    string `json:"via,omitempty"`
	Source string `json:"source,omitempty"`
	// LoginSource is the address the session was made from, fixed. Source is the address of the last
	// request, which a web session is free to change (A-3490).
	LoginSource string    `json:"login-source,omitempty"`
	Local       string    `json:"local,omitempty"`
	Auth        string    `json:"auth,omitempty"`
	Key         string    `json:"key,omitempty"`
	Parent      string    `json:"parent,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Started     time.Time `json:"started"`
	LastActive  time.Time `json:"last-active"`
	// Interactive says the session has a terminal. Safe mode needs one, as a script's
	// session ends with the script and would revert every time.
	Interactive bool `json:"interactive,omitempty"`
	// CommitMode is staged or auto (D-05). Empty is staged. The client drives an auto
	// session's commits, and this marks them, so history can group them and one rollback
	// can undo them.
	CommitMode string `json:"commit-mode,omitempty"`
	// Declared says the client described the session, as the CLI does. M2's simple client
	// doesn't, and its sessions keep M2's rules.
	Declared bool `json:"-"`
	// SecondFactor is wanted while a password login of a user with TOTP hasn't given its code, enrol
	// while one with totp-required hasn't enrolled, and done after (A-502). Until then the API
	// refuses the session everything else.
	SecondFactor      string `json:"second-factor,omitempty"`
	secondFactorTries int
	// MustChange holds the session to set-password on its own row: its user's must-change-password
	// was set when it began.
	MustChange bool `json:"must-change,omitempty"`
	// Recorded says the session's channel, source, method and key are the login helper's record
	// of the login, not the client's word (A-806).
	Recorded bool `json:"recorded,omitempty"`
	// UserID is the id of the user row a web session was made for, so a session does not follow a name to
	// a different row.
	UserID string `json:"-"`

	// startedAt and activeAt are Started and LastActive on the elapsed clock, which a stepped wall clock
	// does not move. The lifetime and idle limits read these; the wall times are for display.
	startedAt, activeAt time.Duration
	// idleWarned says the idle warning was published since the last activity.
	idleWarned bool

	// done closes when the session is killed or ends, so what belongs to it, a shell or a
	// held connection, ends with it.
	done chan struct{}
}

// SessionOptions describe a session as the client that opens it sees it: the CLI knows its
// channel, its terminal, and from sshd which address and key it came by. They're the
// client's word, shown as such, and decide nothing about access, which sshd and the login
// helpers already settled. Where the login helper left a record of the login the client's
// process belongs to, its channel, source, method and key replace the client's (A-806); and
// whether a second factor is asked is decided by that record alone.
type SessionOptions struct {
	Via    string `json:"via"`
	Source string `json:"source"`
	// Local is the box's address and port the session reached, and Auth how it logged in.
	Local       string `json:"local"`
	Auth        string `json:"auth"`
	Key         string `json:"key"`
	Interactive bool   `json:"interactive"`
	PID         int    `json:"pid"`
	Declared    bool   `json:"-"`
}

// NewSession starts a session for a user.
func (e *Engine) NewSession(a Actor) (Session, error) {
	return e.NewSessionWith(a, SessionOptions{Via: a.Via, Source: a.Source})
}

// NewSessionWith starts a session with what the client says about it. An SSH login over
// max-sessions is refused.
func (e *Engine) NewSessionWith(a Actor, o SessionOptions) (Session, error) {
	now := e.now().UTC()
	if o.Via == "" {
		o.Via = a.Via
	}
	// A client's word about its source is never the replicator's marker: five checks (the escalation
	// rule among them) are skipped for the replicated commit that carries it.
	if o.Source == schemaha.ReplicaSource {
		o.Source = ""
	}
	s := &Session{ID: schema.NewID(), User: a.User, Group: a.Group, Via: o.Via, Source: o.Source, Local: o.Local, Auth: o.Auth, Key: o.Key,
		PID: o.PID, Interactive: o.Interactive, Declared: o.Declared, Started: now, LastActive: now,
		startedAt: e.elapsed(), activeAt: e.elapsed(), done: make(chan struct{})}
	method := ""
	if r, ok := e.findLogin(a); ok {
		s.Via, s.Source, s.Auth, s.Key, s.Recorded = r.Channel, r.From, r.Method, r.Key, true
		method = r.Method
	}
	s.LoginSource = s.Source
	s.SecondFactor = e.secondFactorFor(a.User, method)
	s.MustChange = e.mustChangeFor(a.User, method)
	// One session start at a time from the check to the insert, so that the limits hold under
	// concurrent requests.
	e.sessionStartMu.Lock()
	defer e.sessionStartMu.Unlock()
	reaped, err := e.sessionRoom(s)
	for _, r := range reaped {
		// Not silent: an idle session ended to make room is on record.
		if aerr := e.audit.Append(store.AuditEntry{Event: "session.reap", User: r.User, Via: "system", Session: r.ID, Result: "success",
			Detail: "idle since " + r.LastActive.Format(time.RFC3339) + ", to make room for a new session"}); aerr != nil {
			e.log.Error("audit write failed", "event", "session.reap", "error", aerr)
		}
	}
	if err != nil {
		return Session{}, err
	}
	entry := a.entry("session.start")
	entry.Session, entry.Result = s.ID, "success"
	entry.Via, entry.Source = s.Via, s.Source
	if s.Key != "" {
		entry.Detail = "key " + s.Key
	}
	if s.SecondFactor != "" {
		entry.Detail = strings.TrimSpace(entry.Detail + " second factor " + s.SecondFactor)
	}
	if s.Recorded {
		entry.Detail = strings.TrimSpace(entry.Detail + " by " + s.Auth + ", as the login was recorded")
	} else if a.PID > 0 && o.Declared {
		entry.Detail = strings.TrimSpace(entry.Detail + " no login record, so taken as by password")
	}
	if err := e.audit.Append(entry); err != nil {
		return Session{}, err
	}
	if s.Declared && e.opts.OnLogin != nil {
		e.opts.OnLogin(*s)
	}
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	e.sessions[s.ID] = s
	return *s, nil
}

// MaxSessionsPerUser is how many sessions one user may hold, and SessionIdleReap how long a session
// no login record stands behind may go without a request before a new session of its user may
// take its place (A-1112).
const (
	MaxSessionsPerUser = 32
	SessionIdleReap    = time.Hour
)

// sessionRoom checks the limits for a session about to start, and reaps what may be reaped to make
// room. Only a session the login helper recorded counts against the SSH max-sessions: a client can
// declare any channel it likes, so a declared one counts for nothing there.
func (e *Engine) sessionRoom(s *Session) (reaped []Session, err error) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if s.Recorded && s.Via == "ssh" {
		limit := e.sshMaxSessions()
		n := 0
		for _, other := range e.sessions {
			if other.Recorded && other.Via == "ssh" {
				n++
			}
		}
		if n >= limit {
			return nil, refuse(ErrConflict, "E-SESSION", "max-sessions", "/system/service/ssh",
				fmt.Sprintf("there are already %d SSH sessions, which is max-sessions", n))
		}
	}
	count := func() (n int) {
		for _, other := range e.sessions {
			if other.User == s.User {
				n++
			}
		}
		return n
	}
	for count() >= MaxSessionsPerUser {
		var idlest *Session
		for _, other := range e.sessions {
			if other.User == s.User && !other.Recorded && e.now().Sub(other.LastActive) >= SessionIdleReap &&
				(idlest == nil || other.LastActive.Before(idlest.LastActive)) {
				idlest = other
			}
		}
		if idlest == nil {
			return reaped, refuse(ErrConflict, "E-SESSION", "max-sessions-per-user", "/system/user/session",
				fmt.Sprintf("%s already has %d sessions, which is the most one user may hold; end one, or wait for an idle one to expire", s.User, MaxSessionsPerUser))
		}
		reaped = append(reaped, *idlest)
		e.endSessionLocked(idlest.ID)
	}
	return reaped, nil
}

// findLogin is the login helper's record of how the session a peer opens was logged in, found
// from the peer's process (A-806). Only a peer named by the kernel has a process to look from.
func (e *Engine) findLogin(a Actor) (login.SessionRecord, bool) {
	if a.PID <= 0 {
		return login.SessionRecord{}, false
	}
	if e.opts.FindLogin != nil {
		return e.opts.FindLogin(a.PID, a.User)
	}
	if e.opts.LoginDir == "" {
		return login.SessionRecord{}, false
	}
	return login.FindSessionRecord(e.opts.LoginDir, a.PID, a.User)
}

// SessionDone returns a channel that closes when a session ends or is killed, or nil for no
// such session.
func (e *Engine) SessionDone(id string) <-chan struct{} {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if s := e.sessions[id]; s != nil {
		return s.done
	}
	return nil
}

// SessionInfo returns a session, if it exists.
func (e *Engine) SessionInfo(id string) (Session, bool) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	s := e.sessions[id]
	if s == nil {
		return Session{}, false
	}
	return *s, true
}

// Touch records input on a session, for its idle timer and last-active.
func (e *Engine) Touch(id string) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if s := e.sessions[id]; s != nil {
		s.LastActive, s.activeAt, s.idleWarned = e.now().UTC(), e.elapsed(), false
	}
}

// KillSession ends a session and every session it started, such as a shell. Its client
// sees its held connection close and exits. A session holding safe mode is then a lost
// session, and its grace period starts (system.md, /system/user/session).
func (e *Engine) KillSession(a Actor, id string) error {
	e.guardMu.Lock()
	s := e.sessions[id]
	if s == nil {
		e.guardMu.Unlock()
		return refuse(ErrNotFound, "E-ROW", "row", "/system/user/session", "no session "+id)
	}
	if s.User != a.User && !a.Can(PermUserAdmin) {
		e.guardMu.Unlock()
		return refuse(ErrForbidden, "E-PERM", "permission", "/system/user/session", "killing another user's session needs user-admin")
	}
	e.guardMu.Unlock()
	entry := a.entry("session.kill")
	entry.Result, entry.Detail = "success", s.User+" "+s.Via+" session "+id
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	e.endSessionLocked(id)
	return nil
}

// endSessionLocked removes a session and its children, closing each one's done channel.
func (e *Engine) endSessionLocked(id string) {
	s := e.sessions[id]
	if s == nil {
		return
	}
	delete(e.sessions, id)
	if s.done != nil {
		close(s.done)
	}
	if s.Via == "web" && e.web.saved.Load() {
		// Saved for a planned restart that has not come yet: the file must not bring it back.
		go e.resaveWebSessions()
	}
	if e.guard.Safe != nil && e.guard.Safe.OwnerSession == id {
		e.markSeenLocked()
	}
	for cid, c := range e.sessions {
		if c.Parent == id {
			e.endSessionLocked(cid)
		}
	}
}

// childSession records a session started by another, such as a shell, under it.
func (e *Engine) childSession(a Actor, parent, via string) (*Session, error) {
	e.guardMu.Lock()
	p := e.sessions[parent]
	e.guardMu.Unlock()
	if p == nil {
		return nil, refuse(ErrConflict, "E-SESSION", "session", "", "a shell needs a CLI session to belong to")
	}
	now := e.now().UTC()
	s := &Session{ID: schema.NewID(), User: a.User, Group: a.Group, Via: via, Source: p.Source, LoginSource: p.LoginSource, Local: p.Local, Auth: p.Auth, Key: p.Key, Parent: parent,
		Started: now, LastActive: now, startedAt: e.elapsed(), activeAt: e.elapsed(), Interactive: p.Interactive, done: make(chan struct{})}
	// The row the user is, so a commit that replaces them under the same name ends the shell.
	_, cfg := e.Running()
	s.UserID = userRowID(cfg, a.User)
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if e.sessions[parent] == nil {
		return nil, refuse(ErrConflict, "E-SESSION", "session", "", "the CLI session ended")
	}
	e.sessions[s.ID] = s
	return s, nil
}

// endChild ends a child session when what it ran has finished.
func (e *Engine) endChild(id string) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	e.endSessionLocked(id)
}

// SessionValid reports whether a session id belongs to a user.
func (e *Engine) SessionValid(user, id string) bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	s := e.sessions[id]
	return s != nil && s.User == user
}

// EndSession closes a session. If it held safe mode, this counts as losing the
// session: the grace period starts now.
func (e *Engine) EndSession(a Actor) error {
	entry := a.entry("session.end")
	entry.Result = "success"
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	e.endSessionLocked(a.Session)
	if e.guard.Safe != nil && e.guard.Safe.OwnerSession == a.Session {
		e.markSeenLocked()
	}
	return nil
}

// Heartbeat keeps a safe-mode guard alive. It counts only from the owner's session:
// a second open tab shouldn't keep the guard alive, so that one working path can't
// hide a problem on another.
func (e *Engine) Heartbeat(a Actor) error {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if e.guard.Safe == nil {
		return refuse(ErrConflict, "E-GUARD", "not-held", "", "safe mode is off")
	}
	if e.guard.Safe.OwnerSession != a.Session || a.Session == "" {
		return refuse(ErrForbidden, "E-GUARD", "not-owner", "",
			fmt.Sprintf("safe mode is held by %s: a heartbeat only counts from that session", e.guard.Safe.OwnerUser))
	}
	e.markSeenLocked()
	if s := e.sessions[a.Session]; s != nil {
		s.LastActive, s.activeAt, s.idleWarned = e.lastSeen, e.seenAt, false
	}
	// A timer starts again from the owner's sign of life.
	if g := e.guard.Safe; g.Deadline != nil && g.TimeoutMillis > 0 {
		timeout := time.Duration(g.TimeoutMillis) * time.Millisecond
		d := e.lastSeen.UTC().Add(timeout)
		// Moved on the elapsed clock, as the revert is judged on it (A-2931).
		due := dueTime{at: e.seenAt + timeout, set: true}
		if !g.due.set || due.at-g.due.at > time.Second {
			old, oldDue := g.Deadline, g.due
			g.Deadline, g.due = &d, due
			if err := e.saveGuardLocked(); err != nil {
				g.Deadline, g.due = old, oldDue
				return err
			}
		}
	}
	return nil
}

// Attach holds a guard alive for as long as the connection is open, and the returned
// function ends that. It's how the CLI and web UI signal liveness: sshd or a
// WebSocket heartbeat closes the connection when the path dies, which starts the
// grace period.
func (e *Engine) Attach(a Actor) (release func(), err error) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if e.guard.Safe == nil {
		return nil, refuse(ErrConflict, "E-GUARD", "not-held", "", "safe mode is off")
	}
	if e.guard.Safe.OwnerSession != a.Session || a.Session == "" {
		return nil, refuse(ErrForbidden, "E-GUARD", "not-owner", "",
			fmt.Sprintf("safe mode is held by %s: only that session can hold it", e.guard.Safe.OwnerUser))
	}
	generation := e.guardGen
	e.attached++
	return func() {
		e.guardMu.Lock()
		defer e.guardMu.Unlock()
		// The guard may have ended or moved while this connection was open. Then this
		// connection's count went with it, and it mustn't take from a newer one's.
		if e.guardGen == generation {
			e.attached--
			e.markSeenLocked()
		}
	}, nil
}

// saveGuard writes the guard state with guardMu held. Called before anything that
// relies on it, so the disk never has less guard than memory.
func (e *Engine) saveGuardLocked() error {
	if e.guard.Safe == nil && e.guard.Confirm == nil {
		return e.stateDir.Remove(guardFile)
	}
	return e.stateDir.Save(guardFile, e.guard)
}

// SafeStatus describes a held guard.
type SafeStatus struct {
	Owner      string     `json:"owner"`
	Session    string     `json:"session"`
	Via        string     `json:"via,omitempty"`
	Since      time.Time  `json:"since"`
	Checkpoint int        `json:"checkpoint"`
	Commits    int        `json:"commits"` // what the prompt shows: <SAFE 2>
	Grace      string     `json:"grace"`
	Deadline   *time.Time `json:"deadline,omitempty"`
	// RevertFailed says the revert didn't work, and the box is in its failsafe state.
	RevertFailed bool `json:"revert-failed,omitempty"`
}

// ConfirmStatus describes a commit waiting for confirmation.
type ConfirmStatus struct {
	Rev      int       `json:"rev"`
	Previous int       `json:"previous"`
	Deadline time.Time `json:"deadline"`
	User     string    `json:"user"`
	// Left is the whole seconds until the revert, rounded down, on the clock the revert runs on: what a client
	// counts down from, as its own clock and the box's need not agree (A-4318).
	Left int64 `json:"left"`
}

// secondsLeft is the whole seconds until a deadline, rounded down and never below 0: by the elapsed clock if it
// was armed in this process, else by the wall-clock time it was stored with.
func (e *Engine) secondsLeft(d dueTime, wall time.Time) int64 {
	var left time.Duration
	if d.set {
		left = d.at - e.elapsed()
	} else {
		left = wall.Sub(e.now())
	}
	if left <= 0 {
		return 0
	}
	return int64(left / time.Second)
}

// SafeModeOptions tunes turning safe mode on.
type SafeModeOptions struct {
	// Timeout reverts after this long whatever else happens. A serial console needs
	// it, as it can't detect a pulled cable.
	Timeout time.Duration
}

func (e *Engine) guardRefusal(a Actor) *schema.Problem {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if g := e.guard.Safe; g != nil && !g.RevertFailed && (g.OwnerSession != a.Session || a.Session == "") {
		return &schema.Problem{Severity: schema.SevError, Code: "E-GUARD", Rule: "safe-mode-held",
			Message: fmt.Sprintf("safe mode is held by %s since %s. There's one guard on the box, because reverting across someone else's commit would be unsafe. Take it over, or wait",
				g.OwnerUser, g.Since.UTC().Format(time.RFC3339))}
	}
	if g := e.guard.Confirm; g != nil && !g.RevertFailed {
		return &schema.Problem{Severity: schema.SevError, Code: "E-GUARD", Rule: "confirm-pending",
			Message: fmt.Sprintf("commit %d is waiting for confirmation from %s until %s. Confirm it first, because reverting it across a newer commit would be unsafe",
				g.Rev, g.User, e.shown(g.due, g.Deadline).UTC().Format(time.RFC3339))}
	}
	return nil
}

// SafeModeOn records a checkpoint: the current revision and the owner session.
func (e *Engine) SafeModeOn(ctx context.Context, a Actor, opts SafeModeOptions) (*SafeStatus, error) {
	if err := a.require(PermSafeMode, ""); err != nil {
		return nil, err
	}
	if s, ok := e.SessionInfo(a.Session); ok && s.Declared && !s.Interactive {
		// A script's session ends with the script, so safe mode there would revert every
		// time. A timer is what a session that can't be watched has instead.
		return nil, refuse(ErrConflict, "E-GUARD", "not-interactive", "/safe-mode",
			"safe mode needs a terminal, as this session ends with the script: use a commit with a confirm time, such as 5m")
	}
	if a.Session == "" {
		return nil, refuse(ErrInvalid, "E-SESSION", "session", "", "safe mode needs a session, because losing it is what reverts")
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if g := e.guard.Safe; g != nil {
		return nil, refuse(ErrConflict, "E-GUARD", "safe-mode-held", "",
			fmt.Sprintf("safe mode is already held by %s since %s", g.OwnerUser, g.Since.UTC().Format(time.RFC3339)))
	}
	if g := e.guard.Confirm; g != nil && !g.RevertFailed {
		return nil, refuse(ErrConflict, "E-GUARD", "confirm-pending", "",
			fmt.Sprintf("commit %d is waiting for confirmation: confirm it first", g.Rev))
	}
	rev, _ := e.Running()
	now := e.now().UTC()
	safe := &safeGuard{OwnerSession: a.Session, OwnerUser: a.User, Via: a.Via, Since: now, Checkpoint: rev,
		GraceMillis: e.safeModeGrace().Milliseconds()}
	if opts.Timeout > 0 {
		d := now.Add(opts.Timeout)
		safe.Deadline, safe.due = &d, e.dueAfter(opts.Timeout)
		safe.TimeoutMillis = opts.Timeout.Milliseconds()
	}
	entry := a.entry("safe-mode.on")
	entry.Commit, entry.Result = rev, "success"
	if err := e.audit.Append(entry); err != nil {
		return nil, err
	}
	e.guard.Safe = safe
	if err := e.saveGuardLocked(); err != nil {
		e.guard.Safe = nil
		return nil, err
	}
	e.markSeenLocked()
	e.resetAttachedLocked()
	st := e.safeStatusLocked()
	e.publishSafeMode("on", st)
	return st, nil
}

// publishSafeMode puts a change of the safe-mode guard on the event socket: st is the guard after it
// (nil when it is off).
func (e *Engine) publishSafeMode(op string, st *SafeStatus) {
	d := map[string]any{"state": "off"}
	if st != nil {
		d["state"] = "held"
		if st.RevertFailed {
			d["state"] = "revert-failed"
		}
		d["holder"], d["commits"] = st.Owner, st.Commits
	}
	e.bus.publish(Event{Kind: "safe-mode." + op, Time: e.now().UTC(), Data: d})
}

// resetAttachedLocked forgets connections holding the guard, which from here on hold
// nothing.
func (e *Engine) resetAttachedLocked() {
	e.attached = 0
	e.guardGen++
}

// SafeModeOff keeps everything committed since the checkpoint, and drops the guard. What the commits made
// under it removed is final now, so the removals held for it are settled.
func (e *Engine) SafeModeOff(ctx context.Context, a Actor) error {
	if err := e.acquire(ctx); err != nil {
		return err
	}
	defer e.release()
	if err := e.safeModeOff(a); err != nil {
		return err
	}
	e.Probe("safe-off:cleared")
	e.settleOwed()
	e.settleRemovals(ctx)
	return nil
}

func (e *Engine) safeModeOff(a Actor) error {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if err := e.requireOwnerLocked(a); err != nil {
		return err
	}
	entry := a.entry("safe-mode.off")
	entry.Commit, entry.Result = e.guard.Safe.Checkpoint, "success"
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	prev := e.guard.Safe
	if err := e.noteSettle(settleNote{Kind: settleSafe, Parent: prev.Checkpoint}); err != nil {
		return err
	}
	e.guard.Safe = nil
	if err := e.saveGuardLocked(); err != nil {
		e.guard.Safe = prev
		e.dropSettleNote()
		return err
	}
	e.resetAttachedLocked()
	e.publishSafeMode("off", nil)
	return nil
}

func (e *Engine) requireOwnerLocked(a Actor) error {
	g := e.guard.Safe
	if g == nil {
		return refuse(ErrConflict, "E-GUARD", "not-held", "", "safe mode is off")
	}
	if g.OwnerSession != a.Session || a.Session == "" {
		return refuse(ErrForbidden, "E-GUARD", "not-owner", "",
			fmt.Sprintf("safe mode is held by %s since %s: take it over first", g.OwnerUser, g.Since.UTC().Format(time.RFC3339)))
	}
	return nil
}

// SafeModeDiscard reverts to the checkpoint now.
func (e *Engine) SafeModeDiscard(ctx context.Context, a Actor) (*Report, error) {
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	e.guardMu.Lock()
	err := e.requireOwnerLocked(a)
	var checkpoint int
	if err == nil {
		checkpoint = e.guard.Safe.Checkpoint
	}
	e.guardMu.Unlock()
	if err != nil {
		return nil, err
	}
	entry := a.entry("safe-mode.discard")
	entry.Commit, entry.Result = checkpoint, "success"
	if err := e.audit.Append(entry); err != nil {
		return nil, err
	}
	rep := e.resolveSafeMode(ctx, a, "operator discarded safe mode")
	e.holdFor(a, rep) // as a commit's report is (A-2894, A-5736)
	return rep, nil
}

// SafeModeTakeover moves the guard to another session. The checkpoint stays: the new
// owner now answers for everything since it. Logged, with both names.
func (e *Engine) SafeModeTakeover(ctx context.Context, a Actor) (*SafeStatus, error) {
	if err := a.require(PermSafeMode, ""); err != nil {
		return nil, err
	}
	if a.Session == "" {
		return nil, refuse(ErrInvalid, "E-SESSION", "session", "", "taking over safe mode needs a session")
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	g := e.guard.Safe
	if g == nil {
		return nil, refuse(ErrConflict, "E-GUARD", "not-held", "", "safe mode is off")
	}
	entry := a.entry("safe-mode.takeover")
	entry.Commit, entry.Result = g.Checkpoint, "success"
	entry.Old, entry.New = g.OwnerUser+" session "+g.OwnerSession, a.User+" session "+a.Session
	if err := e.audit.Append(entry); err != nil {
		return nil, err
	}
	prev := *g
	g.OwnerSession, g.OwnerUser, g.Via = a.Session, a.User, a.Via
	if err := e.saveGuardLocked(); err != nil {
		*g = prev
		return nil, err
	}
	e.markSeenLocked()
	e.resetAttachedLocked()
	st := e.safeStatusLocked()
	e.publishSafeMode("takeover", st)
	return st, nil
}

// SafeModeStatus reads the guard. It never waits on an apply.
func (e *Engine) SafeModeStatus() *SafeStatus {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	return e.safeStatusLocked()
}

func (e *Engine) safeStatusLocked() *SafeStatus {
	g := e.guard.Safe
	if g == nil {
		return nil
	}
	s := &SafeStatus{Owner: g.OwnerUser, Session: g.OwnerSession, Via: g.Via, Since: g.Since, Checkpoint: g.Checkpoint,
		Grace: schema.FormatDuration(time.Duration(g.GraceMillis) * time.Millisecond), Deadline: g.Deadline, RevertFailed: g.RevertFailed}
	if g.Deadline != nil {
		d := e.shown(g.due, *g.Deadline)
		s.Deadline = &d
	}
	head := e.commits.Head()
	for rev := g.Checkpoint + 1; rev <= head; rev++ {
		if e.commits.Status(rev) == store.Applied {
			s.Commits++
		}
	}
	return s
}

// ConfirmStatusNow reads a pending confirmation.
func (e *Engine) ConfirmStatusNow() *ConfirmStatus {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if g := e.guard.Confirm; g != nil {
		return &ConfirmStatus{Rev: g.Rev, Previous: g.Previous, Deadline: e.shown(g.due, g.Deadline), User: g.User, Left: e.secondsLeft(g.due, g.Deadline)}
	}
	return nil
}

// Confirm accepts a commit made with a confirm timer. The same user can confirm from
// a new session, since the session that made the commit may be the thing the change
// just broke.
func (e *Engine) Confirm(ctx context.Context, a Actor) error {
	if err := a.require(PermCommit, ""); err != nil {
		return err
	}
	if err := e.acquire(ctx); err != nil {
		return err
	}
	defer e.release()
	_, err := e.confirmGuard(a)
	if err != nil {
		return err
	}
	e.Probe("confirm:cleared")
	// The commit is final now: what it removed can be destroyed, and what followed a user's row is dropped
	// or moved. The note was written before the guard was cleared, so a stop from here to the end
	// of the steps leaves them owed, and boot does them.
	e.settleOwed()
	e.settleRemovals(ctx)
	return nil
}

func (e *Engine) confirmGuard(a Actor) (*confirmGuard, error) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	g := e.guard.Confirm
	if g == nil {
		return nil, refuse(ErrConflict, "E-GUARD", "not-held", "", "no commit is waiting for confirmation")
	}
	if g.User != a.User {
		return nil, refuse(ErrForbidden, "E-GUARD", "not-owner", "", fmt.Sprintf("commit %d is %s's to confirm", g.Rev, g.User))
	}
	entry := a.entry("commit.confirm")
	entry.Commit, entry.Result = g.Rev, "success"
	if err := e.audit.Append(entry); err != nil {
		return nil, err
	}
	// What a confirm settles is noted before the guard is cleared and saved: the note is what a stop after
	// the save leaves behind (A-4073).
	if err := e.noteSettle(settleNote{Kind: settleConfirm, Parent: g.Previous}); err != nil {
		return nil, err
	}
	e.guard.Confirm = nil
	if err := e.saveGuardLocked(); err != nil {
		e.guard.Confirm = g
		e.dropSettleNote()
		return nil, err
	}
	e.bus.publish(Event{Kind: "confirm.confirmed", Rev: g.Rev, Time: e.now().UTC(), Data: map[string]any{"user": a.User}})
	return g, nil
}

// Tick handles anything that's due: a lost session, an expired timer, an old
// candidate. Run calls it often. Tests call it directly with a fake clock, so timer
// behaviour is tested without sleeping.
func (e *Engine) Tick(ctx context.Context) {
	now := e.now()
	e.clk.Check()
	e.syncRetentionAlarm()
	e.expireCandidates(now)
	e.expireWebSessions()
	e.flushUnauth()
	e.guardMu.Lock()
	var safeReason string
	if g := e.guard.Safe; g != nil && !g.RevertFailed {
		grace := time.Duration(g.GraceMillis) * time.Millisecond
		switch {
		case g.Deadline != nil && e.passed(g.due, *g.Deadline, now):
			safeReason = "the safe-mode timer ran out"
		case e.lostLocked(grace):
			safeReason = fmt.Sprintf("session lost: nothing from %s for over %s", g.OwnerUser, schema.FormatDuration(grace))
		}
	}
	confirmDue := e.guard.Confirm != nil && !e.guard.Confirm.RevertFailed && e.passed(e.guard.Confirm.due, e.guard.Confirm.Deadline, now)
	open := e.guard.Safe != nil || e.guard.Confirm != nil
	e.guardMu.Unlock()
	if open {
		// A commit that is not final yet, whose removals are held for it (A-3968).
		e.graph.Pending(ctx)
	}
	if safeReason == "" && !confirmDue {
		return
	}
	if err := e.acquire(ctx); err != nil {
		return
	}
	defer e.release()
	// Look again now that any apply has finished: the owner may have turned it off,
	// or confirmed, while this waited. An apply in progress also isn't lost liveness
	// of its own making, so the times are read fresh.
	now = e.now()
	if safeReason != "" {
		e.guardMu.Lock()
		g := e.guard.Safe
		still := false
		if g != nil && !g.RevertFailed {
			grace := time.Duration(g.GraceMillis) * time.Millisecond
			still = (g.Deadline != nil && e.passed(g.due, *g.Deadline, now)) || e.lostLocked(grace)
		}
		e.guardMu.Unlock()
		if still {
			e.resolveSafeMode(ctx, System, safeReason)
			return
		}
	}
	if confirmDue {
		e.guardMu.Lock()
		g := e.guard.Confirm
		still := g != nil && !g.RevertFailed && e.passed(g.due, g.Deadline, now)
		e.guardMu.Unlock()
		if still {
			e.resolveConfirm(ctx, g, "the confirm timer ran out")
		}
	}
}

// Run calls Tick often, and tidies up history once an hour, until ctx ends. Housekeeping runs on a
// goroutine of its own, one pass at a time: the first pass after a start reads every retained
// revision, and the confirm and safe-mode timers must not wait for it (A-2935). Run
// returns once a pass under way has ended.
func (e *Engine) Run(ctx context.Context) {
	e.startForwarding()
	go e.forwardLoop(ctx)
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	h := time.NewTicker(time.Hour)
	defer h.Stop()
	first := time.NewTimer(e.opts.FirstHousekeep)
	defer first.Stop()
	var busy atomic.Bool
	var passes sync.WaitGroup
	defer passes.Wait()
	housekeep := func() {
		if !busy.CompareAndSwap(false, true) {
			e.log.Warn("housekeeping is still running from the last pass, so this one is skipped")
			return
		}
		passes.Add(1)
		go func() {
			defer passes.Done()
			defer busy.Store(false)
			if g := e.opts.HousekeepGate; g != nil {
				g()
			}
			if err := e.Housekeep(ctx, secretMinAge); err != nil && ctx.Err() == nil {
				e.log.Error("housekeeping", "error", err)
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Tick(ctx)
		case <-first.C:
			housekeep()
		case <-h.C:
			housekeep()
		}
	}
}

// secretMinAge protects a secret that's just been stored and whose reference hasn't
// reached a saved candidate yet.
const secretMinAge = time.Hour

// resolveSafeMode reverts every commit since the checkpoint (D-02) and drops the
// guard. It works even if the checkpoint is what's running, as a partly applied
// commit may need undoing. Holds lock.
func (e *Engine) resolveSafeMode(ctx context.Context, a Actor, reason string) *Report {
	e.guardMu.Lock()
	g := e.guard.Safe
	e.guardMu.Unlock()
	if g == nil {
		return &Report{Status: StatusNoChange}
	}
	_, before := e.Running()
	rep := e.revertTo(ctx, g.Checkpoint, store.SourceSafeModeRevert, a, reason)
	entry := a.entry("safe-mode.reverted")
	entry.Commit, entry.Detail = g.Checkpoint, reason
	entry.Result = "success"
	if rep.Status == StatusRevertFailed {
		entry.Result = "failed"
		e.mustAudit(entry)
		e.updateGuard(func(s *guardState) { s.Safe.RevertFailed = true })
		e.publishSafeMode("revert", e.SafeModeStatus())
		return rep
	}
	e.mustAudit(entry)
	e.updateGuard(func(s *guardState) {
		s.Safe = nil
		// The revert also undid anything a pending confirm was guarding.
		s.Confirm = nil
	})
	_, runCfg := e.Running()
	e.afterRevertSettled(before, runCfg)
	e.pruneManaged(runCfg)
	e.publishSafeMode("revert", nil)
	e.settleRemovals(ctx)
	return rep
}

func (e *Engine) resolveConfirm(ctx context.Context, g *confirmGuard, reason string) *Report {
	_, before := e.Running()
	rep := e.revertTo(ctx, g.Previous, store.SourceConfirmRevert, System, reason)
	entry := System.entry("commit.confirm-expired")
	entry.Commit, entry.Detail = g.Rev, reason
	entry.Result = "success"
	if rep.Status == StatusRevertFailed {
		entry.Result = "failed"
		e.mustAudit(entry)
		e.updateGuard(func(s *guardState) { s.Confirm.RevertFailed = true })
		return rep
	}
	e.mustAudit(entry)
	e.updateGuard(func(s *guardState) { s.Confirm = nil })
	// What the lapsed commit's own claims made, and the revert ended, is pruned now that nothing waits.
	_, runCfg := e.Running()
	e.afterRevertSettled(before, runCfg)
	e.pruneManaged(runCfg)
	// The revert is final and nothing waits for a confirm now: what the lapsed commit made and the revert
	// removed is settled.
	e.settleRemovals(ctx)
	e.bus.publish(Event{Kind: "confirm.expired", Rev: g.Rev, Time: e.now().UTC(), Data: map[string]any{"user": g.User}})
	return rep
}

// clearFailedGuards ends guards whose revert failed: a commit has now applied, so an
// operator has taken charge of what's running.
func (e *Engine) clearFailedGuards() {
	e.guardMu.Lock()
	failed := (e.guard.Safe != nil && e.guard.Safe.RevertFailed) || (e.guard.Confirm != nil && e.guard.Confirm.RevertFailed)
	e.guardMu.Unlock()
	if !failed {
		return
	}
	e.updateGuard(func(s *guardState) {
		if s.Safe != nil && s.Safe.RevertFailed {
			s.Safe = nil
		}
		if s.Confirm != nil && s.Confirm.RevertFailed {
			s.Confirm = nil
		}
	})
}

func (e *Engine) updateGuard(f func(*guardState)) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	f(&e.guard)
	if e.guard.Safe == nil {
		e.resetAttachedLocked()
	}
	if err := e.saveGuardLocked(); err != nil {
		e.log.Error("clearing the guard", "error", err)
		e.raiseAlarm("guard", "the guard file can't be updated: "+err.Error())
	}
}
