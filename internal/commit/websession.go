package commit

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Web sessions (A-1532, A-1560). The web process forwards a login; the core checks the password
// with login.CheckPassword, applies the service's allowed-from and max-sessions, opens a session
// with the record and hands back a token. The core keeps only the token's SHA-256, so a memory dump
// of the session table is not a set of working cookies. Idle and lifetime are enforced here, not in
// the browser.

// ErrWebLogin is every refusal a web login gets, whatever the reason.
var ErrWebLogin = errors.New("login failed")

// ErrWebFull is a login whose name, password and source all passed, refused only because the session table is full:
// the web service's max-sessions, or the user's own limit. It is told apart from ErrWebLogin, as by then the caller has
// proved who it is and learns nothing it could not see by logging in; before that every refusal reads the same (A-4353).
var ErrWebFull = errors.New("the web sessions are full")

// ErrWebBusy is returned when the two password checks allowed at once are in use and stay in use.
var ErrWebBusy = errors.New("busy")

// WebCheckWait is how long a login waits for one of the two password-check places (A-1533).
var WebCheckWait = 5 * time.Second

// WebChecks is how many password checks run at once, box-wide.
const WebChecks = 2

// WebLoginRequest is a login the web process forwards.
type WebLoginRequest struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Source   string `json:"source"`
	Local    string `json:"local"`
}

// WebLoginResult is a good login: the token the browser holds, the CSRF token the pages carry, and
// the second factor state.
type WebLoginResult struct {
	Token        string `json:"token"`
	CSRF         string `json:"csrf"`
	SecondFactor string `json:"second-factor,omitempty"`
}

// WebSessionView is what the signed-in page shows.
type WebSessionView struct {
	ID           string    `json:"id"`
	User         string    `json:"user"`
	Source       string    `json:"source"`
	Started      time.Time `json:"started"`
	Expires      time.Time `json:"expires"`
	CSRF         string    `json:"csrf"`
	SecondFactor string    `json:"second-factor,omitempty"`
}

type webSess struct {
	session string
	csrf    string
}

type webState struct {
	mu     sync.Mutex
	byHash map[string]*webSess
	sem    chan struct{}
	once   sync.Once
	// refused is when a refused source was last audited, by session and address group.
	refused map[string]time.Time
	// termProgram and termGID are what a terminal runs and the gid it runs as (SetTerminal).
	termProgram string
	termGID     int
	// saved is set once SaveWebSessions has written the file for a planned restart: from then on a web
	// session that ends is taken out of it again, and Close writes it a last time.
	saved atomic.Bool
}

func (w *webState) init() {
	w.once.Do(func() {
		w.byHash = map[string]*webSess{}
		w.sem = make(chan struct{}, WebChecks)
	})
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// webServiceRow is the running config's /system/service/web value for a field, default applied.
func (e *Engine) webServiceValue(field string) schema.Value {
	_, cfg := e.Running()
	if r, ok := cfg.Row(system.WebServicePath, schema.SingletonID); ok {
		if v := r.Get(field); !v.IsZero() {
			return v
		}
	}
	return system.Default(&system.WebService, field)
}

// WebServiceFrom says whether the web service's allowed-from lets a source in: empty lets the zone
// in, a prefix holds it, or an alias has it. An alias with nothing in it lets nobody in. Sources are
// unmapped first.
func (e *Engine) WebServiceFrom(svc string, src netip.Addr) bool {
	path := system.WebServicePath
	if svc == "api" {
		path = system.APIServicePath
	}
	_, cfg := e.Running()
	r, ok := cfg.Row(path, schema.SingletonID)
	if !ok || len(r.Get("allowed-from").Items()) == 0 {
		return true
	}
	src = src.Unmap().WithZone("")
	for _, it := range r.Get("allowed-from").Items() {
		if p, err := netip.ParsePrefix(it.Str()); err == nil {
			a := p.Addr()
			bits := p.Bits()
			if a.Is4In6() && bits >= 96 {
				a, bits = a.Unmap(), bits-96
			}
			if pp, err := a.Prefix(bits); err == nil && pp.Contains(src) {
				return true
			}
			continue
		}
		if e.opts.SourceAliasHas != nil && e.opts.SourceAliasHas(cfg, it.Str(), src) {
			return true
		}
	}
	return false
}

// auditBound cuts a client's text to n bytes for the audit log.
func auditBound(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

func (e *Engine) webLoginFailed(req WebLoginRequest, reason string) error {
	if !e.unauthAllow(auditBound(req.Source, 64)) {
		return ErrWebLogin // counted in the minute's summary
	}
	// What the client sent is bounded before it is recorded: a name that is not shaped like a user's is
	// recorded as a marker with its length, and the source and the reason are cut.
	user, detail := req.Name, strings.TrimSpace(auditBound(reason, 200)+" "+auditBound(req.Local, 64))
	if !login.ValidName(user) {
		user = login.UnknownUser
		detail = fmt.Sprintf("%s (the name tried was %d bytes and is not shaped like a user name)", detail, len(req.Name))
	}
	e.mustAudit(store.AuditEntry{Event: "login", User: user, Via: "web", Source: auditBound(req.Source, 64), Result: "failed",
		Detail: detail})
	return ErrWebLogin
}

// WebLogin checks a login the web process forwarded. The reason for a refusal goes to the audit log
// and never to the caller: a wrong name, a wrong password, a lockout and a source outside allowed-from all give
// ErrWebLogin (ErrWebBusy only when the checks are busy). A full session table, found only after all of those passed,
// gives ErrWebFull (A-4353).
func (e *Engine) WebLogin(req WebLoginRequest) (WebLoginResult, error) {
	e.web.init()
	select {
	case e.web.sem <- struct{}{}:
	default:
		t := time.NewTimer(WebCheckWait)
		select {
		case e.web.sem <- struct{}{}:
			t.Stop()
		case <-t.C:
			return WebLoginResult{}, ErrWebBusy
		}
	}
	defer func() { <-e.web.sem }()
	src, err := login.ParseSource(req.Source)
	if err != nil {
		return WebLoginResult{}, e.webLoginFailed(req, "no usable source address")
	}
	// The session and the audit record the source in the one form (a link-local one with its zone); the
	// password check and its lockout see the address alone.
	checkSource := src.String()
	req.Source = login.SourceText(req.Source)
	if e.opts.LoginDir == "" {
		return WebLoginResult{}, e.webLoginFailed(req, "no login cache")
	}
	if e.webServiceValue("disabled").Bool() {
		return WebLoginResult{}, e.webLoginFailed(req, "the web service is off")
	}
	cache, err := login.Open(e.opts.LoginDir, true)
	if err != nil {
		return WebLoginResult{}, e.webLoginFailed(req, "login cache: "+err.Error())
	}
	// The password is checked first, whatever else will refuse, so the time taken says nothing about
	// which check failed, and the lockout counts every attempt from the source.
	pw := []byte(req.Password)
	err = cache.CheckPassword(login.Request{User: req.Name, Password: pw, Source: checkSource, Channel: login.ChannelWeb, Now: e.now()})
	clear(pw)
	if err != nil {
		var ref *login.Refusal
		reason := "error"
		if errors.As(err, &ref) {
			reason = ref.Reason
		}
		return WebLoginResult{}, e.webLoginFailed(req, reason)
	}
	if !e.WebServiceFrom("web", src) {
		return WebLoginResult{}, e.webLoginFailed(req, "source "+src.String()+" isn't in the web service's allowed-from")
	}
	a := e.ActorForSession(req.Name)
	a.Via, a.Source = "web", req.Source
	token, err := newToken()
	if err != nil {
		return WebLoginResult{}, err
	}
	csrf, err := newToken()
	if err != nil {
		return WebLoginResult{}, err
	}
	s, err := e.newWebSession(a, req, hashToken(token), csrf)
	if err != nil {
		// Audited as any refusal, then said as what it is: the password was right (A-4353).
		e.webLoginFailed(req, err.Error())
		return WebLoginResult{}, ErrWebFull
	}
	e.mustAudit(store.AuditEntry{Event: "login", User: req.Name, Group: a.Group, Via: "web", Source: req.Source, Session: s.ID, Result: "success",
		Detail: strings.TrimSpace("password " + req.Local)})
	return WebLoginResult{Token: token, CSRF: csrf, SecondFactor: s.SecondFactor}, nil
}

// newWebSession opens the session. It counts against max-sessions among the web ones, and the second
// factor is decided as for any password login.
func (e *Engine) newWebSession(a Actor, req WebLoginRequest, hash, csrf string) (Session, error) {
	e.web.mu.Lock()
	defer e.web.mu.Unlock()
	max := int(e.webServiceValue("max-sessions").Int())
	n := 0
	e.guardMu.Lock()
	for _, s := range e.sessions {
		if s.Via == "web" && s.Recorded {
			n++
		}
	}
	e.guardMu.Unlock()
	if n >= max {
		return Session{}, errors.New("there are already as many web sessions as max-sessions")
	}
	s, err := e.NewSessionWith(a, SessionOptions{Via: "web", Source: req.Source, Local: req.Local, Auth: login.MethodPassword, Interactive: true})
	if err != nil {
		return Session{}, err
	}
	// The record the session stands on is the web process's word, vouched for by the socket's peer
	// uid, not a client's: mark it so, and ask for the second factor as a password login does.
	e.guardMu.Lock()
	if live := e.sessions[s.ID]; live != nil {
		live.Via, live.Source, live.LoginSource, live.Local, live.Auth, live.Recorded = "web", req.Source, req.Source, req.Local, login.MethodPassword, true
		live.SecondFactor = e.secondFactorFor(a.User, login.MethodPassword)
		_, cfg := e.Running()
		live.UserID = userRowID(cfg, a.User)
		s = *live
	}
	e.guardMu.Unlock()
	e.web.byHash[hash] = &webSess{session: s.ID, csrf: csrf}
	return s, nil
}

// WebSessionByToken finds the live session a token belongs to. The token is hashed and the hash looked
// up, so a token that is not exactly one the core made finds nothing.
func (e *Engine) WebSessionByToken(token string) (WebSessionView, bool) {
	e.web.init()
	if token == "" {
		return WebSessionView{}, false
	}
	h := hashToken(token)
	e.web.mu.Lock()
	ws := e.web.byHash[h]
	e.web.mu.Unlock()
	if ws == nil {
		return WebSessionView{}, false
	}
	s, ok := e.SessionInfo(ws.session)
	if !ok || s.Via != "web" {
		e.web.mu.Lock()
		delete(e.web.byHash, h)
		e.web.mu.Unlock()
		return WebSessionView{}, false
	}
	return WebSessionView{ID: s.ID, User: s.User, Source: s.Source, Started: s.Started, Expires: s.Started.Add(e.webLifetime()), CSRF: ws.csrf,
		SecondFactor: e.SecondFactor(s.ID)}, true
}

// WebCSRFOK compares a request's CSRF token with the session's, in constant time.
func WebCSRFOK(view WebSessionView, got string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(view.CSRF)) == 1
}

func (e *Engine) webLifetime() time.Duration {
	d, err := schema.ParseDuration(e.webServiceValue("session-lifetime").Str())
	if err != nil || d <= 0 {
		return 12 * time.Hour
	}
	return d
}

// WebLogout ends the session a token belongs to.
func (e *Engine) WebLogout(token string) {
	v, ok := e.WebSessionByToken(token)
	if !ok {
		return
	}
	e.endWebSession(v.ID, v.User, "logout")
}

func (e *Engine) endWebSession(id, user, reason string) {
	e.mustAudit(store.AuditEntry{Event: "session.end", User: user, Via: "web", Session: id, Result: "success", Detail: reason})
	e.guardMu.Lock()
	e.endSessionLocked(id)
	e.guardMu.Unlock()
	// The event socket tells the page its session has gone, and why (the user in Detail until the
	// event carries its own field).
	e.Publish("session.end", "user="+user+" session="+id+" reason="+reason)
}

// idleLimit is a user's inactivity-timeout, and whether its policy is to log out.
func (e *Engine) idleLimit(user string) (time.Duration, bool) {
	d, pol := e.idleSettings(user)
	return d, pol == "logout"
}

// idleSettings is a user's inactivity-timeout and inactivity-policy.
func (e *Engine) idleSettings(user string) (time.Duration, string) {
	_, cfg := e.Running()
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() != user {
			continue
		}
		pol := r.Get("inactivity-policy").Str()
		if pol == "" {
			pol = system.Default(&system.User, "inactivity-policy").Str()
		}
		t := r.Get("inactivity-timeout").Str()
		if t == "" {
			t = system.Default(&system.User, "inactivity-timeout").Str()
		}
		d, err := schema.ParseDuration(t)
		if err != nil {
			d = 10 * time.Minute
		}
		return d, pol
	}
	return 10 * time.Minute, "logout"
}

// IdleWarning is how long before a web session's idle limit the event socket is told, at most (A-320).
const IdleWarning = time.Minute

// idleWarnBefore is when the warning comes for an idle limit d: a minute before it, or half way through a limit of
// under two minutes, and never with less than 20 seconds to answer (WCAG 2.2.1), as the web UI's own warning does
// (A-4316). A minute's warning on a limit of a minute or less came at once, and again after every request.
func idleWarnBefore(d time.Duration) time.Duration {
	w := min(d/2, IdleWarning)
	return max(w, 20*time.Second)
}

// expireWebSessions ends the web sessions that have gone idle, past the user's inactivity-timeout
// counted from a request that was not marked background, or past the lifetime from login, whichever
// the traffic. Each is audited with its reason. Tick calls it.
func (e *Engine) expireWebSessions() {
	e.web.init()
	// Both limits are read on the elapsed clock: a wall clock stepped back or forward neither ends a
	// session early nor keeps it past its limit.
	el := e.elapsed()
	life := e.webLifetime()
	type end struct{ id, user, why string }
	var ends, warns []end
	e.guardMu.Lock()
	for _, s := range e.sessions {
		if s.Via != "web" {
			continue
		}
		switch {
		case el-s.startedAt >= life:
			ends = append(ends, end{s.ID, s.User, "session-lifetime reached"})
		default:
			if d, logout := e.idleLimit(s.User); logout {
				idle := el - s.activeAt
				switch {
				case idle >= d:
					ends = append(ends, end{s.ID, s.User, "idle for the user's inactivity-timeout"})
				case d-idle <= idleWarnBefore(d) && !s.idleWarned:
					s.idleWarned = true
					warns = append(warns, end{s.ID, s.User, ""})
				}
			}
		}
	}
	e.guardMu.Unlock()
	for _, x := range warns {
		e.Publish("session.idle-warning", "user="+x.user+" session="+x.id)
	}
	for _, x := range ends {
		e.endWebSession(x.id, x.user, x.why)
	}
	// Forget tokens whose session has gone.
	e.web.mu.Lock()
	for h, ws := range e.web.byHash {
		if _, ok := e.SessionInfo(ws.session); !ok {
			delete(e.web.byHash, h)
		}
	}
	e.web.mu.Unlock()
}

// WebSessionCount is the live web sessions, for the status.
func (e *Engine) WebSessionCount() int {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	n := 0
	for _, s := range e.sessions {
		if s.Via == "web" {
			n++
		}
	}
	return n
}

// WebSocketRefused records a connection to the web socket from a process that is not the web
// process (A-1531). The attempt is refused and audited, so a local process poking at the socket is
// seen.
func (e *Engine) WebSocketRefused(uid int, known bool) {
	d := "peer uid unknown"
	if known {
		d = "peer uid " + strconv.Itoa(uid)
	}
	e.mustAudit(store.AuditEntry{Event: "web.socket-refused", User: "system", Via: "system", Result: "refused", Detail: d})
}

// WebRequestSource holds a web session to the address a request came from (A-3490). A session is not
// bound to the address it logged in from, so a phone moving between wifi and mobile data keeps its
// page; but every request is checked as the login was: the user's allowed-address and the web service's
// allowed-from. A refused request is answered E-SOURCE-1 and audited (at most once a minute for each
// session and address), and the session stays, so moving back to an allowed network carries on. The
// source of a request that passes becomes the session's last source, which the audit and the session
// list show, and which a commit that narrows allowed-from is judged against.
func (e *Engine) WebRequestSource(id, source string) error {
	src, err := login.ParseSource(source)
	if err != nil {
		return refuse(ErrForbidden, "E-SOURCE-1", "source", "", "this session can't be used from this address")
	}
	e.guardMu.Lock()
	s := e.sessions[id]
	if s == nil {
		e.guardMu.Unlock()
		return refuse(ErrNotFound, "E-SESSION", "session", system.SessionPath, "no such session")
	}
	user, userID := s.User, s.UserID
	e.guardMu.Unlock()
	ok := e.WebServiceFrom("web", src)
	if ok {
		_, cfg := e.Running()
		if row, found := cfg.Row(system.UserPath, userID); found && userID != "" {
			var ps []string
			for _, it := range row.Get("allowed-address").Items() {
				ps = append(ps, it.Str())
			}
			ok = login.InPrefixes(src, ps)
		} else {
			ok = false
		}
	}
	if !ok {
		key := id + "/" + sourceGroup(src)
		now := e.now()
		e.web.init()
		e.web.mu.Lock()
		if e.web.refused == nil {
			e.web.refused = map[string]time.Time{}
		}
		last, seen := e.web.refused[key]
		quiet := seen && now.Sub(last) < time.Minute
		if !quiet {
			if len(e.web.refused) > 1024 {
				for k, t := range e.web.refused {
					if now.Sub(t) >= time.Minute {
						delete(e.web.refused, k)
					}
				}
			}
			e.web.refused[key] = now
		}
		e.web.mu.Unlock()
		if !quiet {
			e.mustAudit(store.AuditEntry{Event: "session.refused-source", User: user, Via: "web", Source: login.SourceText(source), Session: id, Result: "denied",
				Detail: "the session was used from an address its user or the web service does not allow"})
		}
		return refuse(ErrForbidden, "E-SOURCE-1", "source", "", "this session can't be used from this address")
	}
	e.guardMu.Lock()
	if live := e.sessions[id]; live != nil {
		live.Source = login.SourceText(source)
	}
	e.guardMu.Unlock()
	return nil
}

// sourceGroup is the key a source's refusals are counted under: an IPv4 address whole, an IPv6 address
// by its /64, as the web process's limits do.
func sourceGroup(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
