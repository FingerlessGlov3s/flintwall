package commit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// set-password, expire-password and must-change-password (A-1444 settled the rows; the build is here).
// A user flagged must-change-password who logs in with a password has a session held to set-password
// on their own row until it is done, as enrolment is held to enrol-totp (A-502). A key login has no
// password to change and is not held.

const passwordsFile = "password-changed.json"

var passwordsMu sync.Mutex

// userByName finds a user row in the running config.
func (e *Engine) userByName(name string) (schema.Row, bool) {
	_, cfg := e.Running()
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// mustChangeFor says whether a new session of user, logged in by method, is held to a password change.
func (e *Engine) mustChangeFor(user, method string) bool {
	if user == "" || user == "root" || user == "system" || method == login.MethodPublicKey {
		return false
	}
	r, ok := e.userByName(user)
	return ok && r.Get("must-change-password").Bool()
}

// MustChangePassword says whether a session is held to set-password.
func (e *Engine) MustChangePassword(id string) bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	s := e.sessions[id]
	return s != nil && s.MustChange
}

// userMustChange is whether the user's row says so, for requests that come with no session.
func (e *Engine) userMustChange(user string) bool {
	r, ok := e.userByName(user)
	return ok && r.Get("must-change-password").Bool()
}

// recordPasswordChanges notes when each user's password reference changed between two configs.
func (e *Engine) recordPasswordChanges(prev, next *schema.Config) {
	var changed []string
	for _, r := range next.Rows(system.UserPath) {
		ref := r.Get("password").Str()
		if ref == "" {
			continue
		}
		if old, ok := prev.Row(system.UserPath, r.ID); !ok || old.Get("password").Str() != ref {
			changed = append(changed, r.ID)
		}
	}
	if len(changed) == 0 {
		return
	}
	passwordsMu.Lock()
	defer passwordsMu.Unlock()
	m := map[string]string{}
	if _, err := e.stateDir.Load(passwordsFile, &m); err != nil {
		e.log.Error("password change times can't be read", "error", err)
	}
	if m == nil {
		m = map[string]string{}
	}
	for _, id := range changed {
		m[id] = e.now().UTC().Format(time.RFC3339)
	}
	if err := e.stateDir.Save(passwordsFile, m); err != nil {
		e.log.Error("password change times can't be saved", "error", err)
	}
}

// passwordChanged is when a user's password was last set, or empty.
func (e *Engine) passwordChanged(id string) string {
	passwordsMu.Lock()
	defer passwordsMu.Unlock()
	m := map[string]string{}
	e.stateDir.Load(passwordsFile, &m)
	return m[id]
}

// passwordAction carries out set-password and expire-password.
func (e *Engine) passwordAction(ctx context.Context, a Actor, selector, name string, args map[string]any) (map[string]any, error) {
	o := e.reg.Object(system.UserPath)
	_, cfg := e.Running()
	row, ok := schema.FindRow(o, cfg, selector)
	user := ""
	if ok {
		user = row.Get("name").Str()
	}
	en := a.entry("user." + name)
	en.Path = system.UserPath + " " + user
	own := ok && user == a.User
	// A token may set or expire another user's password when it holds user-admin (A-2836), never its own
	// user's: the permission is checked below, as for a person.
	if a.Token != "" && (own || !a.Can(PermUserAdmin)) {
		why := "an API token needs the user-admin permission to run " + name + " on another user"
		if own {
			why = "an API token can't run " + name + " on its own user: run it from a session"
		}
		return nil, refuse(ErrForbidden, "E-USER-7", "token-login", system.UserPath, why)
	}
	if !ok {
		// The refusals another user's row meets first come first, so someone who may not touch users is
		// answered the same for a user that is there and one that is not.
		if err := a.requirePath(PermWrite, system.UserPath); err != nil {
			return nil, err
		}
		if !a.Can(PermUserAdmin) {
			what := "setting another user's password"
			if name == "expire-password" {
				what = "expiring a password"
			}
			return nil, refuse(ErrForbidden, "E-PERM", "permission", system.UserPath, what+" needs the user-admin permission")
		}
		return nil, refuse(ErrNotFound, "E-ROW", "row", system.UserPath, "no user "+selector)
	}
	switch name {
	case "set-password":
		// A person changes their own, whatever their group, giving the current password (A-2260); another
		// user's needs user-admin, and a group that holds everything theirs gives (A-2261).
		if !own {
			if err := a.requirePath(PermWrite, system.UserPath); err != nil {
				return nil, err
			}
			if !a.Can(PermUserAdmin) {
				return nil, refuse(ErrForbidden, "E-PERM", "permission", system.UserPath, "setting another user's password needs the user-admin permission")
			}
			if err := e.refuseEscalation(a, cfg, row, en); err != nil {
				return nil, err
			}
			// A web session that sets the password of a user who reaches a shell gives its own current
			// password, as the config write of the same field asks (A-3934).
			if e.webChecked(a) && shellAllowed(cfg, user) {
				if err := e.requireCurrentPassword(a, a.User, args, en); err != nil {
					return nil, err
				}
			}
		} else if err := e.requireCurrentPassword(a, user, args, en); err != nil {
			return nil, err
		}
		pw, _ := args["password"].(string)
		if pw == "" {
			return nil, refuse(ErrInvalid, "E-REQUIRED", "required", system.UserPath, "password must be set")
		}
		fields := map[string]any{"password": pw}
		if row.Get("must-change-password").Bool() {
			fields["must-change-password"] = false
		}
		unspare := e.sparePasswordSession(user, a.Session)
		_, err := e.SystemCommit(ctx, "system", []SystemRow{{Path: system.UserPath, ID: row.ID, Fields: fields}}, "password of "+user+" set by "+a.User, false)
		unspare()
		if err != nil {
			en.Result = "failed"
			e.mustAudit(en)
			return nil, passwordPolicyError(err)
		}
		e.guardMu.Lock()
		for _, s := range e.sessions {
			if s.User == user {
				s.MustChange = false
			}
		}
		e.guardMu.Unlock()
		en.Result = "success"
		e.mustAudit(en)
		return map[string]any{"changed": true}, nil
	case "expire-password":
		if err := a.requirePath(PermWrite, system.UserPath); err != nil {
			return nil, err
		}
		if !a.Can(PermUserAdmin) {
			return nil, refuse(ErrForbidden, "E-PERM", "permission", system.UserPath, "expiring a password needs the user-admin permission")
		}
		if err := e.refuseEscalation(a, cfg, row, en); err != nil {
			return nil, err
		}
		if _, err := e.SystemCommit(ctx, "system", []SystemRow{{Path: system.UserPath, ID: row.ID, Fields: map[string]any{"must-change-password": true}}},
			"password of "+user+" expired by "+a.User, false); err != nil {
			en.Result = "failed"
			e.mustAudit(en)
			return nil, err
		}
		en.Result = "success"
		e.mustAudit(en)
		return map[string]any{"expired": user, "note": "They are held to set-password at their next password login."}, nil
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", system.UserPath, "this object has no such action")
}

// passwordPolicyError turns a refused commit into the policy's own words, which never hold the password.
func passwordPolicyError(err error) error {
	var ce *Error
	if errors.As(err, &ce) {
		return err
	}
	return fmt.Errorf("the password was not set: %w", err)
}

// sessionOrigin is the channel and source a session's requests count under: the session's own, as at login.
func (e *Engine) sessionOrigin(a Actor) (via, source string) {
	via, source = a.Via, a.Source
	if a.Session != "" {
		e.guardMu.Lock()
		if s := e.sessions[a.Session]; s != nil {
			via, source = s.Via, s.Source
		}
		e.guardMu.Unlock()
	}
	return via, source
}

// refuseToken is A-2260: a token is not the person, so it can't change how its user logs in, whatever
// its scope or permissions. It is the first check of every action that does.
func refuseToken(a Actor, path, name string) error {
	if a.Token == "" {
		return nil
	}
	return refuse(ErrForbidden, "E-USER-7", "token-login", path,
		name+" changes how a user logs in, which an API token can never do: run it from a session")
}

// requireCurrentPassword is A-2260 for a person changing their own password or second factor: the
// current password comes in the same request. A wrong one counts as a failed login from the session's
// source, toward the same lockout, and is audited, with the attempt, never the password. A user with no
// password has none to give, and is let through: there is nothing to steal by asking.
func (e *Engine) requireCurrentPassword(a Actor, user string, args map[string]any, en store.AuditEntry) error {
	if r, ok := e.userByName(user); ok && r.Get("password").Str() == "" {
		return e.requireCurrentCode(a, user, args, en) // no password to give: a current code, if a second factor is enrolled (A-2370)
	}
	if e.opts.LoginDir == "" {
		return refuse(ErrForbidden, "E-USER-8", "current-password", system.UserPath, "the login cache can't be read, so the current password can't be checked")
	}
	cache, err := login.Open(e.opts.LoginDir, true)
	if err != nil {
		return refuse(ErrForbidden, "E-USER-8", "current-password", system.UserPath, "the login cache can't be read, so the current password can't be checked")
	}
	// The session's own channel and source count: they are what a login from there counted.
	via, source := e.sessionOrigin(a)
	if _, ok := cache.User(user); ok && cache.Secrets != nil && cache.Secrets.Hashes[user] == "" {
		return e.requireCurrentCode(a, user, args, en) // no password set: a current code, if a second factor is enrolled (A-2370)
	}
	pw, _ := args["current-password"].(string)
	if pw == "" {
		return refuse(ErrInvalid, "E-USER-8", "current-password", system.UserPath, "give your current password with this: current-password")
	}
	b := []byte(pw)
	release, busy := e.pwChecks.take(user)
	if busy != nil {
		clear(b)
		return busy
	}
	err = cache.CheckCurrentPassword(user, b, source, channelOf(via), e.now())
	release()
	clear(b)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, login.ErrNoPassword):
		return e.requireCurrentCode(a, user, args, en)
	}
	var ref *login.Refusal
	detail := "the current password could not be checked"
	if errors.As(err, &ref) {
		detail = ref.Reason
		if strings.HasPrefix(ref.Reason, "locked out") {
			detail = "locked out"
		}
	}
	en.Result, en.Detail = "failed", "the current password was not accepted: "+detail
	e.mustAudit(en)
	return refuse(ErrForbidden, "E-USER-8", "current-password", system.UserPath, "the current password was not accepted")
}

// refuseEscalation is A-2261 for an action on another user's row: their group must give nothing the
// actor's does not hold. The refusal is audited, and says what is missing.
func (e *Engine) refuseEscalation(a Actor, cfg *schema.Config, row schema.Row, en store.AuditEntry) error {
	w := credentialEscalation(a, cfg, row)
	if w == "" {
		return nil
	}
	en.Result, en.Detail = "failed", "refused: "+row.Get("name").Str()+"'s group gives "+w+", which the actor doesn't hold"
	e.mustAudit(en)
	return refuse(ErrForbidden, "E-GROUP-5", "no-escalation", system.UserPath,
		fmt.Sprintf("%s's group gives %s, which you don't hold: you can only change the login of a user whose group gives nothing more than yours", row.Get("name").Str(), w))
}

// PasswordChecks is how many current-password checks run at once, box-wide, and PasswordCheckWait how long
// a request waits for a place. Each is an argon2id hash of 64 MiB and most of a second on a small
// box, and a request with a wrong current password used to start one with nothing to hold it back: 48
// requests of one session were 3 GiB. A web login has its own two places (WebChecks); these are beside
// them, so asking for a change of password can't make a login wait. One user holds at most one place at a
// time, so one session can't take every place.
const PasswordChecks = 2

// PasswordCheckWait is a variable so a test can shorten it.
var PasswordCheckWait = 5 * time.Second

type passwordChecks struct {
	mu     sync.Mutex
	sem    chan struct{}
	byUser map[string]bool
}

func (p *passwordChecks) init() {
	if p.sem == nil {
		p.sem = make(chan struct{}, PasswordChecks)
		p.byUser = map[string]bool{}
	}
}

// take reserves a place for user, waiting up to PasswordCheckWait. A second request of the same user while
// the first runs, and a wait that ends with every place still in use, are refused as too many requests.
// release gives the place back and must be called once.
func (p *passwordChecks) take(user string) (release func(), refused error) {
	p.mu.Lock()
	p.init()
	if p.byUser[user] {
		p.mu.Unlock()
		return nil, refuse(ErrRateLimited, "E-RATE", "password-checks", system.UserPath, "a check of your current password is already running: wait for it, then try again")
	}
	p.byUser[user] = true
	sem := p.sem
	p.mu.Unlock()
	giveUp := func() {
		p.mu.Lock()
		delete(p.byUser, user)
		p.mu.Unlock()
	}
	select {
	case sem <- struct{}{}:
	default:
		t := time.NewTimer(PasswordCheckWait)
		select {
		case sem <- struct{}{}:
			t.Stop()
		case <-t.C:
			giveUp()
			return nil, refuse(ErrRateLimited, "E-RATE", "password-checks", system.UserPath, "the box is checking other passwords: try again in a moment")
		}
	}
	return func() {
		<-sem
		giveUp()
	}, nil
}
