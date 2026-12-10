package commit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Web sessions across a planned restart (A-3501). An addon install, upgrade or removal that changes
// objects restarts the core by design, and web sessions are in memory, so without this everyone would be
// logged out. The core saves them just before the restart and loads them when it starts. The file is on
// /run, a tmpfs, so a reboot never sees it, and it is used only if this boot wrote it a moment ago. A crash
// writes nothing: every web user logs in again, as before.

// WebSessionsFile is where the sessions are saved.
var WebSessionsFile = "/run/flintwall/web-sessions.json"

// webSessionsMaxAge is how long a saved file stays good: a restart takes seconds.
const webSessionsMaxAge = 120 * time.Second

// bootID is this boot's id, so a file left by another boot is refused.
var bootID = func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// bootClock is the boot clock in seconds, which a wall clock step does not move.
var bootClock = func() (float64, error) { return login.BootClock() }

type savedWebFile struct {
	Version int    `json:"version"`
	BootID  string `json:"boot-id"`
	Written int64  `json:"written"`
	// Rev is the running revision the sessions were saved under, so a load can see what changed since: a
	// password changed in between ends its user's sessions.
	Rev      int               `json:"rev,omitempty"`
	Sessions []savedWebSession `json:"sessions"`
}

// savedWebSession is all a session needs to carry on, and nothing more: no candidate (a user's candidates
// are on disk already), no safe-mode attachment and no job. The token is only its SHA-256, as the core
// keeps it.
type savedWebSession struct {
	TokenHash    string `json:"token-hash"`
	CSRF         string `json:"csrf"`
	ID           string `json:"id"`
	User         string `json:"user"`
	UserID       string `json:"user-id"`
	Group        string `json:"group,omitempty"`
	LoginSource  string `json:"login-source,omitempty"`
	Source       string `json:"source,omitempty"`
	Local        string `json:"local,omitempty"`
	Auth         string `json:"auth,omitempty"`
	SecondFactor string `json:"second-factor,omitempty"`
	Tries        int    `json:"second-factor-tries,omitempty"`
	MustChange   bool   `json:"must-change,omitempty"`
	CommitMode   string `json:"commit-mode,omitempty"`
	AgeMS        int64  `json:"age-ms"`
	IdleMS       int64  `json:"idle-ms"`
}

// SaveWebSessions writes the live web sessions for the next start to load. It is called just before a
// planned restart. The core goes on serving until it exits, so from then on the file follows: a web session
// that ends (a logout, a kill, a password change) is taken out of it again, and Close writes it a last time
// (A-3998).
func (e *Engine) SaveWebSessions() error {
	e.web.init()
	e.web.saved.Store(true)
	return e.writeWebSessions()
}

// resaveWebSessions writes the file again after a web session ended, once SaveWebSessions has run.
func (e *Engine) resaveWebSessions() {
	if err := e.writeWebSessions(); err != nil {
		e.log.Warn("the saved web sessions could not be written again after one ended, so they are removed: every web user logs in after the restart", "error", err)
		_ = os.Remove(WebSessionsFile)
	}
}

func (e *Engine) writeWebSessions() error {
	e.webSaveMu.Lock()
	defer e.webSaveMu.Unlock()
	clock, err := bootClock()
	if err != nil {
		return fmt.Errorf("the boot clock can't be read, so web sessions are not kept: %w", err)
	}
	rev, _ := e.Running()
	f := savedWebFile{Version: 1, BootID: bootID(), Written: int64(clock * 1e9), Rev: rev}
	el := e.elapsed()
	e.web.mu.Lock()
	byID := map[string]string{}
	csrf := map[string]string{}
	for h, ws := range e.web.byHash {
		byID[ws.session], csrf[ws.session] = h, ws.csrf
	}
	e.web.mu.Unlock()
	e.guardMu.Lock()
	for id, s := range e.sessions {
		h, ok := byID[id]
		if !ok || s.Via != "web" || !s.Recorded {
			continue
		}
		f.Sessions = append(f.Sessions, savedWebSession{TokenHash: h, CSRF: csrf[id], ID: id, User: s.User, UserID: s.UserID, Group: s.Group,
			LoginSource: s.LoginSource, Source: s.Source, Local: s.Local, Auth: s.Auth, SecondFactor: s.SecondFactor, Tries: s.secondFactorTries,
			MustChange: s.MustChange, CommitMode: s.CommitMode, AgeMS: (el - s.startedAt).Milliseconds(), IdleMS: (el - s.activeAt).Milliseconds()})
	}
	e.guardMu.Unlock()
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(WebSessionsFile), 0o755); err != nil {
		return err
	}
	return store.WriteAtomic(WebSessionsFile, data, 0o600)
}

// LoadWebSessions brings back the sessions a planned restart saved, if the file is this boot's and
// recent. The file is removed at once, whatever follows, so it can only ever be used once. Each session is
// kept only if it would still stand under the running config (its user is the same row, the group still
// has the web channel, its last source still passes allowed-address and allowed-from, a second factor is
// not newly required) and its lifetime has not passed counting the time the core was down. It returns how
// many came back and how many were let go; each is audited.
func (e *Engine) LoadWebSessions() (restored, dropped int, err error) {
	data, rerr := os.ReadFile(WebSessionsFile)
	if errors.Is(rerr, fs.ErrNotExist) {
		return 0, 0, nil
	}
	_ = os.Remove(WebSessionsFile)
	if rerr != nil {
		return 0, 0, rerr
	}
	var f savedWebFile
	if err := json.Unmarshal(data, &f); err != nil {
		return 0, 0, fmt.Errorf("the saved web sessions can't be read: %w", err)
	}
	clock, err := bootClock()
	if err != nil {
		return 0, 0, err
	}
	down := time.Duration(clock*1e9-float64(f.Written)) * time.Nanosecond
	switch {
	case f.Version != 1:
		return 0, 0, fmt.Errorf("the saved web sessions are version %d", f.Version)
	case f.BootID == "" || f.BootID != bootID():
		return 0, 0, errors.New("the saved web sessions are from another boot")
	case down < 0 || down > webSessionsMaxAge:
		return 0, 0, fmt.Errorf("the saved web sessions are %s old, which is too old to use", down.Round(time.Second))
	}
	e.web.init()
	_, cfg := e.Running()
	// What the sessions were saved under, so a change since (a password) is seen; the running config when the
	// revision can't be read, which sees less and was the rule before.
	was := cfg
	if f.Rev > 0 {
		if c, err := e.configAt(f.Rev); err == nil {
			was = c
		}
	}
	life := e.webLifetime()
	el := e.elapsed()
	now := e.now().UTC()
	for _, sv := range f.Sessions {
		age := time.Duration(sv.AgeMS)*time.Millisecond + down
		idle := time.Duration(sv.IdleMS)*time.Millisecond + down
		s := &Session{ID: sv.ID, User: sv.User, Group: sv.Group, Via: "web", Source: sv.Source, LoginSource: sv.LoginSource, Local: sv.Local, Auth: sv.Auth,
			Started: now.Add(-age), LastActive: now.Add(-idle), startedAt: el - age, activeAt: el - idle, Interactive: true, CommitMode: sv.CommitMode,
			SecondFactor: sv.SecondFactor, secondFactorTries: sv.Tries, MustChange: sv.MustChange, Recorded: true, UserID: sv.UserID, done: make(chan struct{})}
		why := ""
		switch {
		case sv.TokenHash == "" || sv.ID == "":
			why = "the saved session was not complete"
		case age >= life:
			why = "session-lifetime reached while the core restarted"
		default:
			if row, ok := cfg.Row(system.UserPath, sv.UserID); !ok || row.Get("name").Str() != sv.User {
				why = "the user was removed or replaced"
			} else {
				why = e.webSessionStale(was, cfg, s)
			}
		}
		if why != "" {
			dropped++
			e.mustAudit(store.AuditEntry{Event: "session.end", User: sv.User, Via: "web", Session: sv.ID, Source: sv.Source, Result: "success",
				Detail: "not kept across the restart: " + why})
			continue
		}
		e.guardMu.Lock()
		e.sessions[s.ID] = s
		e.guardMu.Unlock()
		e.web.mu.Lock()
		e.web.byHash[sv.TokenHash] = &webSess{session: s.ID, csrf: sv.CSRF}
		e.web.mu.Unlock()
		restored++
		e.mustAudit(store.AuditEntry{Event: "session.restore", User: sv.User, Group: sv.Group, Via: "web", Session: sv.ID, Source: sv.Source, Result: "success",
			Detail: "kept across the core's planned restart"})
	}
	return restored, dropped, nil
}
