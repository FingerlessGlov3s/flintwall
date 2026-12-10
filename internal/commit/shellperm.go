package commit

import (
	"fmt"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// A shell is a relay the core started for a user who held the shell permission when they opened it. A
// commit that takes the permission away (a group's permissions, a user's group, the user disabled or
// deleted) ends the shells that user has open, by the path a kill uses, and each is on the audit
// record (SECUSER-10).

// shellAllowed says whether the user may hold a shell under cfg. root is the local superuser and has
// no row.
func shellAllowed(cfg *schema.Config, user string) bool {
	if user == "root" {
		return true
	}
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == user {
			return userActor(cfg, user, r).Can(PermShell)
		}
	}
	return false
}

// shellUserReplaced says the row a shell was opened under is gone, or carries another name, whatever
// the name now stands for: as web sessions are, a shell follows the row and not the name.
func shellUserReplaced(cfg *schema.Config, s *Session) bool {
	if s.UserID == "" {
		return false // root, and a session made with no row
	}
	row, ok := cfg.Row(system.UserPath, s.UserID)
	return !ok || row.Get("name").Str() != s.User
}

// endShellsWithoutPermission ends the open shells of users who no longer hold shell in cfg, the
// config a commit has just made the running one. It takes the guard lock itself.
func (e *Engine) endShellsWithoutPermission(cfg *schema.Config) {
	type victim struct{ id, user, parent, why string }
	var vs []victim
	e.guardMu.Lock()
	webShell := webShellOn(cfg)
	for id, s := range e.sessions {
		if s.Via != "shell" {
			continue
		}
		switch {
		case shellUserReplaced(cfg, s):
			vs = append(vs, victim{id, s.User, s.Parent, "the user was removed or replaced"})
		case !shellAllowed(cfg, s.User):
			vs = append(vs, victim{id, s.User, s.Parent, "the user no longer holds the shell permission"})
		case !webShell && e.underWebLocked(s.Parent):
			// A-2262: turning web-shell off ends the web shells already open, those typed in a terminal too.
			vs = append(vs, victim{id, s.User, s.Parent, "web-shell was turned off"})
		}
	}
	e.guardMu.Unlock()
	for _, v := range vs {
		e.mustAudit(store.AuditEntry{Event: "session.kill", User: "system", Via: "system", Session: v.id, Result: "success",
			Detail: fmt.Sprintf("%s shell session %s under session %s: %s", v.user, v.id, v.parent, v.why)})
		e.guardMu.Lock()
		e.endSessionLocked(v.id)
		e.guardMu.Unlock()
	}
}

// webShellOn is whether the web service's web-shell is on in cfg.
func webShellOn(cfg *schema.Config) bool {
	r, ok := cfg.Row(system.WebServicePath, schema.SingletonID)
	return ok && r.Get("web-shell").Bool()
}

// webShellProblems is A-2262: web-shell is turned on only from SSH or the console. A change that sets
// it, made by a web session or an API token, is refused, so a script in the web UI, or a stolen cookie
// or token, can't open the gate it is held by. A replicated commit and the box's own commits are
// not people.
func (e *Engine) webShellProblems(prev, next *schema.Config, a Actor) []schema.Problem {
	if !e.webBound(a) && a.Token == "" {
		return nil
	}
	if !webShellOn(next) || webShellOn(prev) {
		return nil
	}
	return []schema.Problem{{Severity: schema.SevError, Code: "E-WEB-10", Rule: "web-shell-channel", Path: system.WebServicePath, ID: schema.SingletonID,
		Message: "web-shell can only be turned on from SSH or the console, not from the web UI or an API token: make this change in a CLI session"}}
}
