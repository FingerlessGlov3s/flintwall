package commit

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/totp"
)

// TOTP is a second factor on password logins (A-311, A-502). A user's enrolment is their own,
// like their preferences: not config, so it's kept in the state directory, outside the commit
// model, with the secret in the secret store under the master key, and it travels in a backup
// with secrets. totp-required on /system/user is config, and makes a password login enrol before
// it can do anything else.
//
// A session made by a password login of such a user starts with its second factor wanted, and
// the API refuses it everything but the code, the user's own enrolment and ending the session.
// A login by key, or by API token, needs no code. The console asks only while the core is up, so
// the login cache never holds a TOTP secret, only whether a user has one.

const totpFile = "totp.json"

// Second factor states of a session.
const (
	SecondFactorWanted = "wanted" // a code is needed
	SecondFactorEnrol  = "enrol"  // totp-required, and not enrolled: enrolment is needed
	SecondFactorDone   = "done"
)

// totpMaxTries is how many wrong codes a session gets before it's ended. Each also counts toward
// the user's lockout from that source.
const totpMaxTries = 3

// wrongDelay is how long a user waits after n wrong codes in a row before the next is checked:
// a second, doubling with each, to five minutes (A-808). It's the user's, whatever the channel
// and whatever the lockout settings, so guessing a code is slow even at the console, where no
// lockout applies, or with the lockout off.
func wrongDelay(n int) time.Duration {
	if n <= 0 {
		return 0
	}
	if n > 9 {
		return wrongDelayMax
	}
	return min(time.Second<<(n-1), wrongDelayMax)
}

const wrongDelayMax = 5 * time.Minute

// recoveryCodes is how many single-use recovery codes enrolment gives.
const recoveryCodes = 10

type totpRecord struct {
	Secret  string `json:"secret,omitempty"`  // a reference in the secret store
	Pending string `json:"pending,omitempty"` // an enrolment waiting for its first code
	// PendingAt is when it was started: one that waits longer than pendingTTL is dropped.
	PendingAt time.Time `json:"pending-at,omitzero"`
	Enrolled  time.Time `json:"enrolled,omitzero"`
	LastStep  int64     `json:"last-step,omitempty"` // the step of the last code taken, never taken again
	// Wrong counts this user's wrong codes since the last right one, on every channel, and
	// WrongAt is when the last was given. The next code isn't checked before wrongDelay has
	// passed (A-808).
	Wrong   int       `json:"wrong,omitempty"`
	WrongAt time.Time `json:"wrong-at,omitzero"`
	// Recovery is each unused recovery code's argon2id hash.
	Recovery []string `json:"recovery,omitempty"`
	// Changed is when the enrolment last changed (confirmed, recovery codes made, removed) and Removed
	// says it was removed: a removal is kept as a record of its own so that it reaches the peer
	// (SECUSER-12).
	Changed time.Time `json:"changed,omitzero"`
	Removed bool      `json:"removed,omitempty"`
}

var totpMu sync.Mutex

// changeStamp is the time a change to an enrolment is stamped with: now, or one millisecond past the
// record it replaces when that is stamped later. On a pair the newer record wins, so a clock that was
// ahead when an enrolment was made would otherwise pin it: a reset made once the clock was right
// would lose to the old record, and the lost phone's enrolment would come back from the peer. On one
// box a change always beats what it replaces (A-3021). The caller holds totpMu.
func (e *Engine) changeStamp(prev *totpRecord) time.Time {
	t := e.now().UTC()
	if prev != nil && !t.After(prev.Changed) {
		t = prev.Changed.Add(time.Millisecond)
	}
	return t
}

func (e *Engine) loadTOTP() (map[string]*totpRecord, error) {
	m := map[string]*totpRecord{}
	if _, err := e.stateDir.Load(totpFile, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (e *Engine) saveTOTP(m map[string]*totpRecord) error { return e.stateDir.Save(totpFile, m) }

// TOTPEnrolled reports whether a user has a confirmed TOTP enrolment, for the login cache's flag.
func (e *Engine) TOTPEnrolled(user string) bool {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return true // fail closed: a file that can't be read is no proof there's no second factor
	}
	return m[user] != nil && m[user].Secret != ""
}

// totpSecretRefs keeps enrolments' secrets through garbage collection.
func (e *Engine) totpSecretRefs(keep map[string]bool) error {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return err
	}
	for _, r := range m {
		for _, ref := range []string{r.Secret, r.Pending} {
			if ref != "" {
				keep[ref] = true
			}
		}
	}
	return nil
}

// secondFactorFor decides what a new session needs. Only a user with a /system/user row is asked,
// and only for a login that wasn't by key (A-311). method is how the login helper recorded the
// login was made (A-806), never what the client says: the client's word decided this once, and
// anything that could open a session with fields of its choosing could skip the code. A login
// with no record, or whose method isn't known, is taken as a password one.
func (e *Engine) secondFactorFor(user, method string) string {
	if user == "" || user == "root" || user == "system" || method == login.MethodPublicKey {
		return ""
	}
	_, cfg := e.Running()
	var row schema.Row
	found := false
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == user {
			row, found = r, true
		}
	}
	if !found {
		return ""
	}
	if e.TOTPEnrolled(user) {
		return SecondFactorWanted
	}
	if userNeedsTOTP(cfg, row) {
		return SecondFactorEnrol
	}
	return ""
}

// SecondFactor is a session's second factor state: empty when it needs none or has given it.
func (e *Engine) SecondFactor(id string) string {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if s := e.sessions[id]; s != nil && s.SecondFactor != SecondFactorDone {
		return s.SecondFactor
	}
	return ""
}

// UserNeedsSession reports whether a user's requests have to come in a session, as a user with a
// second factor's do: otherwise a request with no session would never be asked for the code.
func (e *Engine) UserNeedsSession(user string) bool {
	return e.secondFactorFor(user, "") != "" || e.userMustChange(user)
}

func channelOf(via string) string {
	switch via {
	case "console":
		return login.ChannelConsole
	case "web":
		return login.ChannelWeb
	}
	return login.ChannelSSH
}

func secondFactorRefused(msg string) error {
	return refuse(ErrForbidden, "E-SECOND-FACTOR", "second-factor", system.UserPath, msg)
}

// VerifySecondFactor takes a session's code: a TOTP code, or one of the user's recovery codes.
// A code is taken once, within one step of now either side and after the last one taken. A wrong
// code counts toward the user's lockout from the session's source, and ends the session after
// totpMaxTries. A locked-out source isn't even checked. Nothing about a code is ever logged.
func (e *Engine) VerifySecondFactor(a Actor, code string) error {
	e.guardMu.Lock()
	s := e.sessions[a.Session]
	var sess Session
	if s != nil {
		sess = *s
	}
	e.guardMu.Unlock()
	if s == nil || sess.User != a.User {
		return refuse(ErrNotFound, "E-SESSION", "session", system.SessionPath, "no such session for this user")
	}
	switch sess.SecondFactor {
	case SecondFactorWanted:
	case SecondFactorEnrol:
		return secondFactorRefused("this account must enrol TOTP first: enrol-totp, then confirm-totp with a code")
	default:
		return refuse(ErrConflict, "E-SECOND-FACTOR", "second-factor", system.SessionPath, "this session needs no code")
	}
	now := e.now()
	channel := channelOf(sess.Via)
	var cache *login.Cache
	if e.opts.LoginDir != "" {
		c, err := login.Open(e.opts.LoginDir, false)
		if err != nil {
			// Fail closed: with no cache, lockouts can't be checked or counted.
			return secondFactorRefused("the login cache can't be read, so a code can't be checked")
		}
		cache = c
		if c.SecondFactorLocked(a.User, sess.Source, channel, now) {
			e.auditSecondFactor(sess, "failed", "locked out from this source")
			return secondFactorRefused("locked out from this source")
		}
	}
	res, how, err := e.checkCode(a.User, code, now)
	if err != nil {
		return err
	}
	if res == codeWait {
		// Not checked, so neither counted nor a try: only said, and audited.
		e.auditSecondFactor(sess, "failed", "not checked: too many wrong codes, the next in "+how)
		return secondFactorRefused("too many wrong codes for this account: the next is checked in " + how)
	}
	if res == codeRight {
		if cache != nil {
			if err := cache.ClearSecondFactorFailures(a.User, sess.Source, channel); err != nil {
				e.log.Error("clearing wrong codes", "user", a.User, "error", err)
			}
		}
		e.guardMu.Lock()
		if s := e.sessions[a.Session]; s != nil {
			s.SecondFactor = SecondFactorDone
		}
		e.guardMu.Unlock()
		e.auditSecondFactor(sess, "success", how)
		return nil
	}
	locked := false
	if cache != nil {
		if locked, err = cache.RecordSecondFactorFailure(a.User, sess.Source, channel, now); err != nil {
			e.log.Error("counting a wrong code", "user", a.User, "error", err)
		}
	}
	e.guardMu.Lock()
	tries := 0
	if s := e.sessions[a.Session]; s != nil {
		s.secondFactorTries++
		tries = s.secondFactorTries
	}
	e.guardMu.Unlock()
	detail := "wrong code"
	if locked {
		detail += ", and now locked out from this source"
	}
	e.auditSecondFactor(sess, "failed", detail)
	// A second to each wrong code, on every channel, the console included, whose lockout never applies.
	e.opts.Sleep(wrongCodePause)
	if tries >= totpMaxTries || locked {
		e.guardMu.Lock()
		e.endSessionLocked(a.Session)
		e.guardMu.Unlock()
		return secondFactorRefused("wrong code: the session has ended")
	}
	return secondFactorRefused("wrong code")
}

// pendingTTL is how long an enrolment may wait for its first code before it is dropped.
const pendingTTL = 10 * time.Minute

// wrongCodePause is how long each wrong code holds its caller.
const wrongCodePause = time.Second

func (e *Engine) auditSecondFactor(s Session, result, detail string) {
	en := store.AuditEntry{Event: "login.second-factor", User: s.User, Group: s.Group, Via: s.Via, Source: s.Source, Session: s.ID,
		Result: result, Detail: detail}
	e.mustAudit(en)
}

// looksLikeRecovery tells a recovery code, five and five letters and digits, from a TOTP code.
func looksLikeRecovery(code string) bool {
	return len(strings.TrimSpace(code)) == 11 && strings.Count(code, "-") == 1
}

type codeResult int

const (
	codeWrong codeResult = iota
	codeRight
	codeWait // not checked: the user's last wrong code was too recent
)

// totpUserLocks serialise the checks of one user's codes, so the wrong-code delay and the use of a
// recovery code or a step hold as they did when one lock covered everything, while the argon2id
// verifications of a recovery code run with totpMu released and other users' checks, and every new
// session's TOTPEnrolled, go on meanwhile.
var (
	totpUserMu    sync.Mutex
	totpUserLocks = map[string]*sync.Mutex{}
)

func totpUserLock(user string) *sync.Mutex {
	totpUserMu.Lock()
	defer totpUserMu.Unlock()
	l := totpUserLocks[user]
	if l == nil {
		l = &sync.Mutex{}
		totpUserLocks[user] = l
	}
	return l
}

// checkCode matches a code against a user's enrolment, recording what it uses before saying yes,
// so a crash can't let the same code in twice. Everything it keeps is the user's own: the last
// step taken, the recovery codes left, and the wrong codes in a row, whose count is saved before
// the answer, so a code is never checked without being counted (A-808).
func (e *Engine) checkCode(user, code string, now time.Time) (codeResult, string, error) {
	ul := totpUserLock(user)
	ul.Lock()
	defer ul.Unlock()

	// Read what the check needs, under totpMu, and let go of it for the slow part.
	totpMu.Lock()
	m, err := e.loadTOTP()
	if err != nil {
		totpMu.Unlock()
		return codeWrong, "", err
	}
	r := m[user]
	if r == nil || r.Secret == "" {
		totpMu.Unlock()
		return codeWrong, "", secondFactorRefused("this account has no TOTP enrolment")
	}
	if next := r.WrongAt.Add(wrongDelay(r.Wrong)); r.Wrong > 0 && now.Before(next) {
		totpMu.Unlock()
		return codeWait, schema.FormatDuration(next.Sub(now).Round(time.Second) + time.Second), nil
	}
	secretRef, lastStep := r.Secret, r.LastStep
	hashes := slices.Clone(r.Recovery)
	totpMu.Unlock()

	right, how := false, ""
	usedHash := ""
	var step int64
	if looksLikeRecovery(code) {
		c := strings.ToLower(strings.TrimSpace(code))
		for _, h := range hashes {
			if login.VerifyPassword([]byte(h), []byte(c)) {
				usedHash, right = h, true
				break
			}
		}
	} else {
		secret, err := e.secrets.Get(secretRef)
		if err != nil {
			return codeWrong, "", secondFactorRefused("the TOTP secret can't be read: " + err.Error())
		}
		s, ok := totp.Match(secret, code, now, lastStep)
		clear(secret)
		if ok {
			step, right = s, true
		}
	}

	// Record it, from the file as it is now: another action may have changed the enrolment while
	// the hashes ran. A recovery code that has gone since is not taken twice.
	totpMu.Lock()
	defer totpMu.Unlock()
	if m, err = e.loadTOTP(); err != nil {
		return codeWrong, "", err
	}
	if r = m[user]; r == nil || r.Secret != secretRef {
		return codeWrong, "", secondFactorRefused("this account's TOTP enrolment changed while the code was checked: try again")
	}
	if usedHash != "" {
		i := slices.Index(r.Recovery, usedHash)
		if i < 0 {
			right = false
		} else {
			r.Recovery = slices.Delete(r.Recovery, i, i+1)
			how = fmt.Sprintf("recovery code, %d left", len(r.Recovery))
		}
	} else if right {
		r.LastStep, how = step, "totp"
	}
	if right {
		r.Wrong, r.WrongAt = 0, time.Time{}
	} else {
		r.Wrong, r.WrongAt = r.Wrong+1, now.UTC()
	}
	if err := e.saveTOTP(m); err != nil {
		// Fail closed: a right code whose use can't be recorded isn't taken.
		return codeWrong, "", err
	}
	if right {
		return codeRight, how, nil
	}
	return codeWrong, "", nil
}

// newRecoveryCodes makes the codes, and their hashes to keep.
func newRecoveryCodes() ([]string, []string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789" // no 0, 1, i, l or o to misread
	var codes, hashes []string
	for range recoveryCodes {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		for i := range b {
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		c := string(b[:5]) + "-" + string(b[5:])
		h, err := login.HashPassword([]byte(c))
		if err != nil {
			return nil, nil, err
		}
		codes, hashes = append(codes, c), append(hashes, string(h))
	}
	return codes, hashes, nil
}

// totpActions are /system/user's actions that a user runs on their own row, whatever their group,
// as nothing about them is config. reset-totp is user-admin's, on anyone's.
var totpActions = map[string]bool{"enrol-totp": true, "confirm-totp": true, "disable-totp": true, "new-recovery-codes": true, "reset-totp": true}

// totpAction carries out the TOTP actions (A-502). Those a person runs on their own row, but confirming, ask for the current password (A-2260, which changed A-321), or a current code when there is no password and a second factor is enrolled (A-2370); an API token is refused all of them.
func (e *Engine) totpAction(ctx context.Context, a Actor, selector, name string, args map[string]any) (map[string]any, error) {
	_, cfg := e.Running()
	o := e.reg.Object(system.UserPath)
	row, ok := schema.FindRow(o, cfg, selector)
	if err := refuseToken(a, system.UserPath, name); err != nil {
		return nil, err
	}
	if !ok {
		// What another user's row is refused first comes first, so the answer for someone who may not is the
		// same for a user that is there and one that is not.
		if name == "reset-totp" {
			if err := a.require(PermUserAdmin, system.UserPath); err != nil {
				return nil, err
			}
		} else {
			return nil, refuse(ErrForbidden, "E-PERM", "own", system.UserPath, "TOTP is enrolled by its own user: "+name+" works on your own row only, and user-admin has reset-totp")
		}
		return nil, refuse(ErrNotFound, "E-ROW", "row", system.UserPath, "no user "+selector)
	}
	user := row.Get("name").Str()
	en0 := a.entry("totp." + name)
	en0.Path = system.UserPath + " " + user
	if name == "reset-totp" {
		if err := a.require(PermUserAdmin, system.UserPath); err != nil {
			return nil, err
		}
		if err := e.refuseEscalation(a, cfg, row, en0); err != nil {
			return nil, err
		}
		// Taking the second factor off a user who reaches a shell leaves the password alone at the door: a web
		// session gives its own current password for it, as for set-password (A-3934, A-3991).
		if user != a.User && e.webChecked(a) && shellAllowed(cfg, user) {
			if err := e.requireCurrentPassword(a, a.User, args, en0); err != nil {
				return nil, err
			}
		}
	} else if user != a.User {
		return nil, refuse(ErrForbidden, "E-PERM", "own", system.UserPath, "TOTP is enrolled by its own user: "+name+" works on your own row only, and user-admin has reset-totp")
	} else if name != "confirm-totp" {
		// Turning a second factor on, off or over is as much a change of how the person logs in as a new
		// password is, and takes the current password with it (A-2260). Confirming the code the new secret
		// shows is the second half of an enrolment that has already given it.
		if err := e.requireCurrentPassword(a, user, args, en0); err != nil {
			return nil, err
		}
	}
	// A wrong code at confirm-totp is a wrong second-factor code: counted from the session's source, paced and
	// locked out as one at a login is. The lockout is read first, before any hash is made.
	var cache *login.Cache
	via, source := e.sessionOrigin(a)
	if name == "confirm-totp" && e.totpHas(user, func(r *totpRecord) bool { return r.Pending != "" }) {
		if e.opts.LoginDir == "" {
			return nil, refuse(ErrForbidden, "E-SECOND-FACTOR", "second-factor", system.UserPath, "the login cache can't be read, so the code can't be checked")
		}
		var err error
		if cache, err = login.Open(e.opts.LoginDir, true); err != nil {
			return nil, refuse(ErrForbidden, "E-SECOND-FACTOR", "second-factor", system.UserPath, "the login cache can't be read, so the code can't be checked")
		}
		if cache.SecondFactorLocked(user, source, channelOf(via), e.now()) {
			return nil, secondFactorRefused("too many wrong codes from this source: try again later")
		}
	}
	// The ten recovery codes are hashed before the enrolments' lock is taken, under a place of the same bound a
	// current-password check has: a session starting waits for that lock, and each hash is 64 MiB.
	// For confirm-totp that is only after the code has matched the pending secret, so a wrong code, which
	// anyone with a session can send as fast as the pause allows, costs no hash and holds no place.
	// The code is checked again under the lock, and a pending secret that changed in between is refused.
	var pre *recoverySet
	if (name == "confirm-totp" && e.pendingCodeMatches(user, args)) ||
		(name == "new-recovery-codes" && e.totpHas(user, func(r *totpRecord) bool { return r.Secret != "" })) {
		release, busy := e.pwChecks.take(user)
		if busy != nil {
			return nil, busy
		}
		codes, hashes, err := newRecoveryCodes()
		release()
		if err != nil {
			return nil, err
		}
		pre = &recoverySet{codes, hashes}
	}
	out, detail, err := e.totpChange(a, user, row, name, args, pre)
	if cache != nil {
		switch {
		case err == nil:
			if cerr := cache.ClearSecondFactorFailures(user, source, channelOf(via)); cerr != nil {
				e.log.Error("clearing wrong codes", "user", user, "error", cerr)
			}
		case detail == "wrong code":
			if locked, cerr := cache.RecordSecondFactorFailure(user, source, channelOf(via), e.now()); cerr != nil {
				e.log.Error("counting a wrong code", "user", user, "error", cerr)
			} else if locked {
				detail += ", and now locked out from this source"
			}
			e.opts.Sleep(wrongCodePause)
		}
	}
	en := a.entry("totp." + name)
	en.Path, en.Detail, en.Result = system.UserPath+" "+user, detail, "success"
	if err != nil {
		en.Result = "failed"
	}
	e.mustAudit(en)
	if err != nil {
		return nil, err
	}
	// The login cache's flag follows at once, so a helper knows before the next pass.
	if name != "enrol-totp" && name != "new-recovery-codes" {
		if _, err := e.Reconcile(ctx, "TOTP "+name+" for "+user); err != nil {
			e.log.Error("reconcile after a TOTP change", "error", err)
		}
	}
	return out, nil
}

// requireCurrentCode is A-2370 for a person with no password changing their own login: with a second
// factor enrolled, a current code from the app comes in the same request, because the key that opened
// the session is then not the only credential to protect. A wrong code counts as a failed login from
// the session's source, toward the same lockout as a wrong code at login, is paced as one is, and is
// audited, never with the code. A recovery code is not taken here. With none enrolled there is nothing
// to give, and the change is accepted: the key is the account's only credential.
func (e *Engine) requireCurrentCode(a Actor, user string, args map[string]any, en store.AuditEntry) error {
	if !e.TOTPEnrolled(user) {
		return nil
	}
	refuseCode := func(detail, msg string) error {
		en.Result, en.Detail = "failed", "the current code was not accepted: "+detail
		e.mustAudit(en)
		return refuse(ErrForbidden, "E-USER-9", "current-code", system.UserPath, msg)
	}
	code, _ := args["current-code"].(string)
	if strings.TrimSpace(code) == "" {
		return refuse(ErrInvalid, "E-USER-9", "current-code", system.UserPath,
			"this account has no password and has a second factor: give a current code from your authenticator app with this: current-code")
	}
	if looksLikeRecovery(code) {
		return refuse(ErrInvalid, "E-USER-9", "current-code", system.UserPath, "give a current code from your authenticator app, not a recovery code")
	}
	if e.opts.LoginDir == "" {
		return refuse(ErrForbidden, "E-USER-9", "current-code", system.UserPath, "the login cache can't be read, so the current code can't be checked")
	}
	cache, err := login.Open(e.opts.LoginDir, true)
	if err != nil {
		return refuse(ErrForbidden, "E-USER-9", "current-code", system.UserPath, "the login cache can't be read, so the current code can't be checked")
	}
	via, source := e.sessionOrigin(a)
	channel := channelOf(via)
	now := e.now()
	if cache.SecondFactorLocked(user, source, channel, now) {
		return refuseCode("locked out from this source", "the current code was not accepted")
	}
	res, how, err := e.checkCode(user, code, now)
	if err != nil {
		return err
	}
	switch res {
	case codeRight:
		if err := cache.ClearSecondFactorFailures(user, source, channel); err != nil {
			e.log.Error("clearing wrong codes", "user", user, "error", err)
		}
		return nil
	case codeWait:
		return refuseCode("not checked: too many wrong codes", "too many wrong codes for this account: the next is checked in "+how)
	}
	locked, err := cache.RecordSecondFactorFailure(user, source, channel, now)
	if err != nil {
		e.log.Error("counting a wrong code", "user", user, "error", err)
	}
	detail := "wrong code"
	if locked {
		detail += ", and now locked out from this source"
	}
	e.opts.Sleep(wrongCodePause)
	return refuseCode(detail, "the current code was not accepted")
}

// recoverySet is recovery codes and their hashes, made before a change takes the enrolments' lock.
type recoverySet struct{ codes, hashes []string }

// pendingCodeMatches says whether the code in args is right for the user's pending enrolment, and the
// enrolment has not expired. It changes nothing: confirm-totp checks again under the lock.
func (e *Engine) pendingCodeMatches(user string, args map[string]any) bool {
	code, _ := args["code"].(string)
	totpMu.Lock()
	m, err := e.loadTOTP()
	var ref string
	if err == nil && m[user] != nil && m[user].Pending != "" && (m[user].PendingAt.IsZero() || e.now().Sub(m[user].PendingAt) <= pendingTTL) {
		ref = m[user].Pending
	}
	totpMu.Unlock()
	if ref == "" {
		return false
	}
	secret, err := e.secrets.Get(ref)
	if err != nil {
		return false
	}
	defer clear(secret)
	_, ok := totp.Match(secret, code, e.now(), 0)
	return ok
}

// totpHas says whether the user's enrolment record exists and pred holds of it.
func (e *Engine) totpHas(user string, pred func(*totpRecord) bool) bool {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	return err == nil && m[user] != nil && pred(m[user])
}

func (e *Engine) totpChange(a Actor, user string, row schema.Row, name string, args map[string]any, pre *recoverySet) (map[string]any, string, error) {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return nil, "", err
	}
	r := m[user]
	switch name {
	case "enrol-totp":
		secret, err := totp.NewSecret()
		if err != nil {
			return nil, "", err
		}
		ref, err := e.secrets.Put(secret)
		if err != nil {
			return nil, "", err
		}
		if r == nil {
			r = &totpRecord{}
			m[user] = r
		}
		r.Removed = false
		r.Pending = ref
		r.PendingAt = e.now().UTC()
		if err := e.saveTOTP(m); err != nil {
			return nil, "", err
		}
		box := "flintwall"
		_, cfg := e.Running()
		if id, ok := cfg.Row(system.Identity.Path, schema.SingletonID); ok && id.Get("name").Str() != "" {
			box = id.Get("name").Str()
		}
		out := map[string]any{"secret": totp.Encoding.EncodeToString(secret), "uri": totp.URI(secret, box, user),
			"note": "Shown once. Add it to an authenticator app, then confirm-totp with the code it shows. Until then nothing changes."}
		clear(secret)
		return out, "pending", nil
	case "confirm-totp":
		if r == nil || r.Pending == "" {
			return nil, "", secondFactorRefused("there's no enrolment waiting: enrol-totp first")
		}
		if !r.PendingAt.IsZero() && e.now().Sub(r.PendingAt) > pendingTTL {
			r.Pending, r.PendingAt = "", time.Time{}
			if r.Secret == "" && !r.Removed {
				delete(m, user)
			}
			if err := e.saveTOTP(m); err != nil {
				return nil, "", err
			}
			return nil, "expired", secondFactorRefused("the enrolment waited too long for its code: enrol-totp again")
		}
		code, _ := args["code"].(string)
		secret, err := e.secrets.Get(r.Pending)
		if err != nil {
			return nil, "", err
		}
		step, ok := totp.Match(secret, code, e.now(), 0)
		clear(secret)
		if !ok {
			return nil, "wrong code", secondFactorRefused("that code doesn't match the new secret: check the app's clock, and try the next code")
		}
		if pre == nil {
			return nil, "", secondFactorRefused("the enrolment changed while it was checked: try again")
		}
		codes, hashes := pre.codes, pre.hashes
		r.Secret, r.Pending, r.PendingAt, r.LastStep, r.Enrolled, r.Recovery = r.Pending, "", time.Time{}, step, e.now().UTC(), hashes
		r.Changed, r.Removed = e.changeStamp(r), false
		r.Wrong, r.WrongAt = 0, time.Time{}
		if err := e.saveTOTP(m); err != nil {
			return nil, "", err
		}
		// A session that had to enrol has now given its second factor.
		if a.Session != "" {
			e.guardMu.Lock()
			if s := e.sessions[a.Session]; s != nil && s.User == user {
				s.SecondFactor = SecondFactorDone
			}
			e.guardMu.Unlock()
		}
		return map[string]any{"enrolled": true, "recovery-codes": codes,
			"note": "Each recovery code works once, in place of a TOTP code. They're shown this once: keep them apart from the app."}, "enrolled", nil
	case "disable-totp", "reset-totp":
		if _, cfg := e.Running(); name == "disable-totp" && userNeedsTOTP(cfg, row) {
			return nil, "", secondFactorRefused("totp-required is set for this user, so TOTP can't be turned off: user-admin has reset-totp, to enrol again")
		}
		if r == nil || r.Removed {
			return nil, "", refuse(ErrConflict, "E-SECOND-FACTOR", "second-factor", system.UserPath, user+" has no TOTP enrolment")
		}
		if r.Secret != "" {
			m[user] = &totpRecord{Removed: true, Changed: e.changeStamp(r)}
		} else {
			delete(m, user) // only a pending enrolment: nothing the peer has
		}
		return map[string]any{"enrolled": false}, "removed", e.saveTOTP(m)
	case "new-recovery-codes":
		if r == nil || r.Secret == "" {
			return nil, "", refuse(ErrConflict, "E-SECOND-FACTOR", "second-factor", system.UserPath, "enrol TOTP first")
		}
		if pre == nil {
			return nil, "", secondFactorRefused("the enrolment changed while it was checked: try again")
		}
		codes, hashes := pre.codes, pre.hashes
		r.Recovery, r.Changed = hashes, e.changeStamp(r)
		return map[string]any{"recovery-codes": codes, "note": "The old recovery codes no longer work."}, "new codes", e.saveTOTP(m)
	}
	return nil, "", refuse(ErrNotFound, "E-ACTION", "action", system.UserPath, "no action "+name)
}

// totpStatus is /system/user's TOTP status for a user.
func (e *Engine) totpStatus(user string) map[string]any {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	out := map[string]any{"totp": "none", "recovery-codes-left": 0}
	if err != nil {
		out["totp"] = "unreadable"
		return out
	}
	if r := m[user]; r != nil {
		switch {
		case r.Secret != "":
			out["totp"], out["recovery-codes-left"] = "enrolled", len(r.Recovery)
			out["totp-enrolled"] = schema.FormatTime(r.Enrolled)
		case r.Pending != "":
			out["totp"] = "pending"
		}
	}
	return out
}

// followTOTPToRows makes the enrolments follow the user rows a commit changed, by row id and not by
// name. A renamed user keeps their enrolment under the new name, so a rename is not a
// way to lose a second factor. A removed user's enrolment goes in the commit that removes them (the
// peer's own commit of the same removal does the same there, and the sync only carries the enrolments
// of users that exist, so no removal record is kept), and a new row never inherits what a
// name's earlier user left, whether the old one went in the same commit or an earlier one. The hourly
// pruneTOTP stays as the net for anything this missed.
func (e *Engine) followTOTPToRows(prev, next *schema.Config) {
	if prev == nil || next == nil {
		return
	}
	nameOf := func(cfg *schema.Config) map[string]string {
		out := map[string]string{}
		for _, r := range cfg.Rows(system.UserPath) {
			out[r.ID] = r.Get("name").Str()
		}
		return out
	}
	was, now := nameOf(prev), nameOf(next)
	type move struct {
		from, to string
		rec      *totpRecord
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil || len(m) == 0 {
		return
	}
	var moves []move
	var gone []string
	taken := map[string]*totpRecord{}
	for id, old := range was {
		nw, still := now[id]
		if still && nw == old {
			continue
		}
		if r := m[old]; r != nil {
			taken[old] = r
		}
		if !still {
			gone = append(gone, old)
		}
	}
	for id, old := range was {
		if nw, still := now[id]; still && nw != old && taken[old] != nil {
			moves = append(moves, move{old, nw, taken[old]})
		}
	}
	// A new row, one with an id the running config did not have, starts with no enrolment.
	var fresh []string
	for id, nw := range now {
		if _, existed := was[id]; !existed {
			fresh = append(fresh, nw)
		}
	}
	changed := false
	for old := range taken {
		delete(m, old)
		changed = true
	}
	sort.Strings(gone)
	for _, old := range gone {
		if taken[old] != nil {
			e.mustAudit(store.AuditEntry{Event: "totp.removed", User: "system", Via: "system", Result: "success", Detail: old + " was removed"})
		}
	}
	for _, name := range fresh {
		if r := m[name]; r != nil {
			delete(m, name)
			changed = true
			e.mustAudit(store.AuditEntry{Event: "totp.removed", User: "system", Via: "system", Result: "success", Detail: "an earlier " + name + "'s enrolment was not given to the new user of that name"})
		}
	}
	sort.Slice(moves, func(i, j int) bool { return moves[i].to < moves[j].to })
	for _, mv := range moves {
		m[mv.to] = mv.rec
		e.mustAudit(store.AuditEntry{Event: "totp.renamed", User: "system", Via: "system", Result: "success", Detail: "the enrolment of " + mv.from + " now belongs to " + mv.to})
	}
	if changed || len(moves) > 0 || len(gone) > 0 {
		if err := e.saveTOTP(m); err != nil {
			e.log.Error("saving TOTP enrolments", "error", err)
		}
	}
}

// pruneTOTP drops the enrolments of users that no longer exist, so a new user of the same name
// doesn't inherit one.
func (e *Engine) pruneTOTP(cfg *schema.Config) {
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil || len(m) == 0 {
		return
	}
	names := map[string]bool{}
	for _, r := range cfg.Rows(system.UserPath) {
		names[r.Get("name").Str()] = true
	}
	changed := false
	for u := range m {
		if !names[u] {
			delete(m, u)
			changed = true
			e.mustAudit(store.AuditEntry{Event: "totp.removed", User: "system", Via: "system", Result: "success", Detail: u + " no longer exists"})
		}
	}
	if changed {
		if err := e.saveTOTP(m); err != nil {
			e.log.Error("saving TOTP enrolments", "error", err)
		}
	}
}

// userNeedsTOTP is whether a user's own totp-required, or their group's, makes TOTP compulsory.
func userNeedsTOTP(cfg *schema.Config, row schema.Row) bool {
	if row.Get("totp-required").Bool() {
		return true
	}
	g, ok := auth.Resolve(cfg, row.Get("group").Str())
	return ok && g.TOTPRequired
}
