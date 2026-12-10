package commit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/shell"
)

// The web terminal (A-3489): the CLI, run by the core as the user's own account, on a terminal the core
// holds, under a child of the web session and handed the session's candidate. It is not a root shell: that
// is /system/shell typed in it, held by web-shell as it is from any web session.

// TerminalProgram is what a terminal runs.
const TerminalProgram = "/usr/bin/flint"

// MaxTerminals is how many terminals one web session may hold open.
const MaxTerminals = 4

// DefaultTerminalGID is the group every Flintwall user's account has, which the API socket belongs to.
const DefaultTerminalGID = 2000

// SetTerminal says what a terminal runs and the gid its user's account has, for a daemon whose socket group
// is not the default and for tests, which run a stand-in program. Empty and zero keep the defaults.
func (e *Engine) SetTerminal(program string, gid int) {
	e.web.init()
	e.web.mu.Lock()
	defer e.web.mu.Unlock()
	e.web.termProgram, e.web.termGID = program, gid
}

// TerminalSession is a running terminal.
type TerminalSession struct {
	ID   string
	Proc *shell.Proc
	// PID is the program's process, the one the core accepts the terminal's session id from.
	PID     int
	drained chan struct{}
	once    sync.Once
}

// Drained says the output has been read to its end, so the terminal can be closed (as for a shell).
func (t *TerminalSession) Drained() { t.once.Do(func() { close(t.drained) }) }

// OpenTerminal starts the CLI on a terminal for a web session. Only a web session that has given its
// second factor and has no password change owed gets one: a token, a CLI session and a half session do not.
func (e *Engine) OpenTerminal(a Actor, rows, cols int, term, candidate string) (*TerminalSession, error) {
	sess, ok := e.SessionInfo(a.Session)
	if a.Token != "" || a.Session == "" || !ok || sess.Via != "web" || sess.User != a.User ||
		(sess.SecondFactor != "" && sess.SecondFactor != SecondFactorDone) || sess.MustChange {
		return nil, refuse(ErrForbidden, "E-TERM-1", "terminal", "/terminal",
			"a terminal is for a signed-in web session that has given its second factor and has no password change owed")
	}
	if candidate != "" {
		if _, err := e.CandidateInfoOf(a, candidate); err != nil {
			return nil, err
		}
	}
	e.guardMu.Lock()
	n := 0
	for _, s := range e.sessions {
		if s.Via == "terminal" && s.Parent == a.Session {
			n++
		}
	}
	e.guardMu.Unlock()
	if n >= MaxTerminals {
		return nil, refuse(ErrConflict, "E-TERM-3", "terminal", "/terminal", fmt.Sprintf("this session has %d terminals open, which is the most; close one first", n))
	}
	_, cfg := e.Running()
	uid, ok := e.allocatedView(cfg).ID(schema.PoolUID, sess.UserID)
	if sess.UserID == "" || !ok {
		return nil, refuse(ErrFailure, "E-TERM-1", "terminal", "/terminal", "this user has no account to run a terminal as")
	}
	e.web.init()
	e.web.mu.Lock()
	program, gid := e.web.termProgram, e.web.termGID
	e.web.mu.Unlock()
	if program == "" {
		program = TerminalProgram
	}
	if gid == 0 {
		gid = DefaultTerminalGID
	}
	child, err := e.childSession(a, a.Session, "terminal")
	if err != nil {
		return nil, err
	}
	base := e.opts.ShellHomeBase
	if base == "" {
		base = shell.HomeBase
	}
	home, ownHome := filepath.Join(base, "terminal-"+strings.ToLower(child.ID)), false
	if e.opts.UserHomeDir != "" {
		// The user's own home keeps the CLI's history and preferences (A-3510). Start checks it is the user's
		// (a real directory, not a link, owned by the user, closed to others) and refuses the terminal if not.
		home, ownHome = filepath.Join(e.opts.UserHomeDir, a.User), true
	}
	o := shell.Options{OwnHome: ownHome, Rows: rows, Cols: cols, TERM: term, Home: home, Program: program, Creds: true, UID: int(uid), GID: gid,
		Env: []string{"FLINTWALL_SESSION=" + child.ID, "TERM=" + terminalTerm(term), "HOME=" + home, "PATH=/usr/bin:/bin", "USER=" + a.User, "LOGNAME=" + a.User}}
	if candidate != "" {
		o.Env = append(o.Env, "FLINTWALL_CANDIDATE="+candidate)
	}
	entry := a.entry("terminal.start")
	entry.Session, entry.Result = child.ID, "started"
	entry.Detail = fmt.Sprintf("terminal for %s, under web session %s", a.User, a.Session)
	if err := e.audit.Append(entry); err != nil {
		e.endChild(child.ID)
		return nil, refuse(ErrFailure, "E-TERM-1", "audit", "/terminal", "no terminal: its start can't be put on the audit record: "+err.Error())
	}
	p, err := shell.Start(o)
	if err != nil {
		e.endChild(child.ID)
		end := a.entry("terminal.end")
		end.Session, end.Result, end.Detail = child.ID, "failed", "didn't start: "+err.Error()
		e.mustAudit(end)
		return nil, refuse(ErrFailure, "E-TERM-1", "start", "/terminal", "the terminal couldn't start: "+err.Error())
	}
	e.guardMu.Lock()
	if s := e.sessions[child.ID]; s != nil {
		s.PID = p.Pid()
	}
	e.guardMu.Unlock()
	started := e.now()
	t := &TerminalSession{ID: child.ID, Proc: p, PID: p.Pid(), drained: make(chan struct{})}
	go func() {
		select {
		case <-p.Done():
		case <-child.done:
			p.Kill()
		}
		p.Wait()
		select {
		case <-t.drained:
		case <-time.After(shellDrainGrace):
		}
		p.PTY.Close()
		if !ownHome {
			os.RemoveAll(home)
		}
		e.endChild(child.ID)
		end := a.entry("terminal.end")
		end.Session, end.Result = child.ID, "success"
		end.Detail = "after " + schema.FormatDuration(e.now().Sub(started).Round(time.Second))
		e.mustAudit(end)
	}()
	return t, nil
}

func terminalTerm(term string) string {
	if term == "" || len(term) > 64 {
		return "xterm-256color"
	}
	for _, c := range term {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "xterm-256color"
		}
	}
	return term
}

// TerminalPeerOK says whether a request that names a terminal's session id comes from the program the core
// started for it: the terminal's session is accepted on the local socket from that process alone (and
// the socket's own check has already matched the peer's uid to the user).
func (e *Engine) TerminalPeerOK(id string, pid int) bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	s := e.sessions[id]
	return s != nil && s.Via == "terminal" && s.PID != 0 && s.PID == pid
}

// TerminalActivity counts what is typed into a terminal as its web session's activity.
func (e *Engine) TerminalActivity(id string) {
	e.guardMu.Lock()
	parent := ""
	if s := e.sessions[id]; s != nil {
		parent = s.Parent
	}
	e.guardMu.Unlock()
	if parent != "" {
		e.Touch(parent)
	}
}

// webBound says whether a is a web session or runs under one, such as a browser terminal. Every rule that
// holds a web session (web-shell turned on, the current password for a new way in, the lockout check and
// its confirm) asks this, never whether the channel is the bare word web: a terminal's requests carry the
// channel terminal, and a stolen cookie reaches it (A-3921).
func (e *Engine) webBound(a Actor) bool {
	return a.Via == "web" || (a.Session != "" && e.underWeb(a.Session))
}

// underWeb says whether a session is a web session or has one among its parents, so the web-shell rule holds
// for a root shell typed in a terminal as it does from the page itself.
func (e *Engine) underWeb(id string) bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	return e.underWebLocked(id)
}

// underWebLocked is underWeb with the guard lock held.
func (e *Engine) underWebLocked(id string) bool {
	for i := 0; i < 8 && id != ""; i++ {
		s := e.sessions[id]
		if s == nil {
			return false
		}
		if s.Via == "web" {
			return true
		}
		id = s.Parent
	}
	return false
}
