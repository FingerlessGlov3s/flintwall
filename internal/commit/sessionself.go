package commit

import (
	"sort"
	"time"
)

// SafeModeSelf is who holds safe mode, as one caller sees it.
type SafeModeSelf struct {
	Held   bool   `json:"held"`
	Mine   bool   `json:"mine"`
	Holder string `json:"holder,omitempty"`
}

// SessionSelf is the answer to GET /rest/session: the caller's own facts, for every kind of request
// (A-3467). A field that does not apply is absent. A session that still owes its second factor, or a
// password change, gets only the few fields it needs to learn that and to end itself.
type SessionSelf struct {
	ID           string `json:"id,omitempty"`
	User         string `json:"user"`
	Group        string `json:"group,omitempty"`
	Via          string `json:"via,omitempty"`
	Source       string `json:"source,omitempty"`
	LoginSource  string `json:"login-source,omitempty"`
	Local        string `json:"local,omitempty"`
	SecondFactor string `json:"second-factor,omitempty"`
	MustChange   *bool  `json:"must-change,omitempty"`
	Started      string `json:"started,omitempty"`
	Expires      string `json:"expires,omitempty"`
	IdleLimit    *int64 `json:"idle-limit,omitempty"`
	IdleLeft     *int64 `json:"idle-left,omitempty"`
	IdlePolicy   string `json:"idle-policy,omitempty"`
	CommitMode   string `json:"commit-mode,omitempty"`
	// SafeMode is nil for a half session.
	SafeMode    *SafeModeSelf     `json:"safe-mode,omitempty"`
	Permissions []string          `json:"permissions,omitempty"`
	Access      map[string]string `json:"access,omitempty"`
	CSRF        string            `json:"csrf,omitempty"`
}

// SessionSelf describes the caller. Access is worked out with the same CanRead and CanWrite a request
// makes (the permission and the group's path rules), so it cannot disagree with them.
func (e *Engine) SessionSelf(a Actor) SessionSelf {
	out := SessionSelf{User: a.User, Group: a.Group, Via: a.Via, Source: a.Source, Local: a.Local}
	var sess Session
	haveSess := false
	if a.Session != "" {
		sess, haveSess = e.SessionInfo(a.Session)
	}
	if haveSess {
		out.ID, out.Group, out.Via = sess.ID, sess.Group, sess.Via
		if out.Group == "" {
			out.Group = a.Group
		}
		out.Source, out.LoginSource, out.Local = sess.Source, sess.LoginSource, sess.Local
		if sess.Via == "web" {
			// The request's own address, which the engine has just recorded, is the last one.
			out.CSRF = e.webCSRF(sess.ID)
		}
	}
	if haveSess {
		out.SecondFactor = sess.SecondFactor
		mc := sess.MustChange
		out.MustChange = &mc
		out.Started = sess.Started.UTC().Format(time.RFC3339)
		if sess.Via == "web" {
			out.Expires = e.webExpires(sess).UTC().Format(time.RFC3339)
		}
		if sf := e.SecondFactor(sess.ID); sf != "" || sess.MustChange {
			// A half session: what it owes, and the means to end itself. Nothing about the box.
			out.Group, out.Source, out.LoginSource, out.Local, out.Started = "", "", "", "", ""
			return out
		}
		if sess.Via == "web" {
			d, pol := e.idleSettings(sess.User)
			out.IdleLimit = secs(d)
			left := d - (e.elapsed() - sess.activeAt)
			if left < 0 {
				left = 0
			}
			out.IdleLeft = secs(left)
			out.IdlePolicy = pol
		}
		out.CommitMode = commitModeOf(&sess)
		out.SafeMode = e.safeModeSelf(sess.ID, a.User)
	} else {
		out.SafeMode = e.safeModeSelf("", a.User)
	}
	for p, on := range a.Perms {
		if on {
			out.Permissions = append(out.Permissions, string(p))
		}
	}
	sort.Strings(out.Permissions)
	out.Access = map[string]string{}
	for _, m := range e.reg.Meta() {
		switch {
		case a.CanWrite(m.Path):
			out.Access[m.Path] = "write"
		case a.CanRead(m.Path):
			out.Access[m.Path] = "read"
		default:
			out.Access[m.Path] = "none"
		}
	}
	return out
}

func secs(d time.Duration) *int64 {
	n := int64(d / time.Second)
	return &n
}

func (e *Engine) safeModeSelf(session, user string) *SafeModeSelf {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if e.guard.Safe == nil {
		return &SafeModeSelf{}
	}
	return &SafeModeSelf{Held: true, Mine: session != "" && e.guard.Safe.OwnerSession == session, Holder: e.guard.Safe.OwnerUser}
}

// webExpires is the wall-clock time a web session's lifetime ends, counted on the elapsed clock so a
// stepped wall clock does not move it.
func (e *Engine) webExpires(s Session) time.Time {
	return e.now().UTC().Add(e.webLifetime() - (e.elapsed() - s.startedAt))
}

// webCSRF is the CSRF token of a web session, or empty.
func (e *Engine) webCSRF(id string) string {
	e.web.init()
	e.web.mu.Lock()
	defer e.web.mu.Unlock()
	for _, ws := range e.web.byHash {
		if ws.session == id {
			return ws.csrf
		}
	}
	return ""
}
