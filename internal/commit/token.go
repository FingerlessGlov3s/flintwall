package commit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// API tokens (A-1492). Use state (last use, refused uses) is kept outside the configuration, in
// config/state/tokens.json, written at most every tokenSaveEvery, so use never makes a commit.

const (
	tokenStateFile = "tokens.json"
	tokenSaveEvery = 10 * time.Second
	tokenExpiring  = 14 * 24 * time.Hour
)

// ErrTokenRefused is what TokenActor answers when a token is not accepted. The reason is for the audit
// log; the client is told only that it was refused.
var ErrTokenRefused = errors.New("the token was refused")

// TokenRefusal carries the reason for the audit log.
type TokenRefusal struct{ Reason string }

func (t *TokenRefusal) Error() string { return ErrTokenRefused.Error() }
func (t *TokenRefusal) Unwrap() error { return ErrTokenRefused }

type tokenUse struct {
	LastUsed       time.Time `json:"last-used,omitzero"`
	LastUsedFrom   string    `json:"last-used-from,omitempty"`
	Refused        int       `json:"refused-uses,omitempty"`
	LastRefusedAt  time.Time `json:"last-refused-at,omitzero"`
	LastRefusedSrc string    `json:"last-refused-from,omitempty"`
}

type tokenLedger struct {
	mu          sync.Mutex
	use         map[string]*tokenUse // by token id
	loaded      bool
	dirty       bool
	savedAt     time.Time
	failures    map[string][]time.Time // lockout: source key to recent refusals
	locked      map[string]time.Time
	auditedAt   map[string]time.Time // per source: the last token.refused entry
	suppress    map[string]int       // refusals not audited since
	sweptAt     time.Time            // the last sweep of auditedAt made because it was full
	manySources int                  // refusals written under manySourcesKey because the table was full
}

func (e *Engine) tokens() *tokenLedger {
	e.tokMu.Lock()
	defer e.tokMu.Unlock()
	if e.tok == nil {
		e.tok = &tokenLedger{use: map[string]*tokenUse{}, failures: map[string][]time.Time{}, locked: map[string]time.Time{},
			auditedAt: map[string]time.Time{}, suppress: map[string]int{}}
	}
	if !e.tok.loaded {
		e.tok.loaded = true
		var m map[string]*tokenUse
		if _, err := e.stateDir.Load(tokenStateFile, &m); err == nil && m != nil {
			e.tok.use = m
		}
	}
	return e.tok
}

// saveTokens writes the use state if it is dirty and has not been written for tokenSaveEvery. A failure
// is logged and use goes on: it is a counter, not a decision.
func (e *Engine) saveTokens(l *tokenLedger, force bool) {
	if !l.dirty || (!force && e.now().Sub(l.savedAt) < tokenSaveEvery) {
		return
	}
	if err := e.stateDir.Save(tokenStateFile, l.use); err != nil {
		e.log.Error("token use state can't be saved", "error", err)
		return
	}
	l.dirty, l.savedAt = false, e.now()
}

// tokenRow finds a token's row by its public id.
func tokenRow(cfg *schema.Config, id string) (schema.Row, bool) {
	for _, r := range cfg.Rows(system.TokenPath) {
		if r.Get("token-id").Str() == id {
			return r, true
		}
	}
	return schema.Row{}, false
}

// tokenLockout reads the lockout settings from the running config.
func (e *Engine) tokenLockout(cfg *schema.Config) login.Lockout {
	r, _ := cfg.Row(system.UserSettingsPath, schema.SingletonID)
	get := func(n string) schema.Value {
		if v := r.Get(n); !v.IsZero() {
			return v
		}
		return system.Default(&system.UserSettings, n)
	}
	dur := func(v schema.Value) time.Duration { d, _ := schema.ParseDuration(v.Str()); return d }
	return login.Lockout{Threshold: int(get("lockout-threshold").Int()), Window: dur(get("lockout-window")),
		Duration: dur(get("lockout-duration")), IPv6Prefix: int(get("lockout-ipv6-prefix").Int())}
}

// TokenActor decides who a bearer token is, for a request from source (an address, with a zone for a
// link-local one) to the box's address local. A refusal waits a second, counts toward the source's
// lockout, and is audited (A-1492). The reason is in the error's TokenRefusal; the client is told only
// that it was refused. Nothing here quotes the token.
func (e *Engine) TokenActor(token, source, local string) (Actor, error) {
	now := e.now()
	_, cfg := e.Running()
	lo := e.tokenLockout(cfg)
	src, err := netip.ParseAddr(strings.TrimSpace(source))
	if err != nil {
		return Actor{}, e.tokenRefused("", source, "unreadable source address", lo, netip.Addr{})
	}
	src = src.Unmap()
	key := login.SourceKey(src, lo.IPv6Prefix)
	l := e.tokens()
	l.mu.Lock()
	until, isLocked := l.locked[key]
	l.mu.Unlock()
	if isLocked && now.Before(until) {
		// Locked sources are refused unchecked, and do not wait: the wait is for guesses.
		return Actor{}, e.tokenReject("", src, "source locked out")
	}
	id, secret, ok := system.ParseToken(token)
	if !ok {
		return Actor{}, e.tokenRefused("", src.String(), "not a token", lo, src)
	}
	row, found := tokenRow(cfg, id)
	if !found {
		return Actor{}, e.tokenRefused(id, src.String(), "unknown token", lo, src)
	}
	name := row.Get("name").Str()
	ref := row.Get("secret").Str()
	if ref == "" {
		return Actor{}, e.tokenRefused(id, src.String(), "no secret", lo, src)
	}
	if why := e.secrets.RetiredReason(ref); why != "" {
		return Actor{}, e.tokenRefused(id, src.String(), "secret "+why, lo, src)
	}
	stored, err := e.secrets.Get(ref)
	if err != nil {
		return Actor{}, e.tokenRefused(id, src.String(), "secrets locked", lo, src)
	}
	if !system.TokenVerify(stored, []byte(secret)) {
		return Actor{}, e.tokenRefused(id, src.String(), "wrong secret", lo, src)
	}
	// The secret is right: now what the token may do, and where from, each refusal with its reason.
	refuse := func(why string) error { return e.tokenRefused(id, src.String(), why, lo, src) }
	if row.Get("disabled").Bool() {
		return Actor{}, refuse("token disabled")
	}
	if exp := row.Get("expires").Str(); exp != "unlimited" && exp != "" {
		if t, err := time.Parse(time.RFC3339, exp); err != nil || !now.Before(t) {
			return Actor{}, refuse("token expired")
		}
	}
	user, ok := cfg.Row(system.UserPath, row.Get("user").Str())
	if !ok || user.Get("disabled").Bool() {
		return Actor{}, refuse("user disabled")
	}
	g, ok := auth.Resolve(cfg, user.Get("group").Str())
	if !ok || !g.CanLogIn("api") {
		return Actor{}, refuse("the user's group doesn't allow the api channel")
	}
	var from []string
	for _, it := range row.Get("allowed-from").Items() {
		from = append(from, it.Str())
	}
	if !system.SourceMatchesWith(src, from, e.zoneResolver()) {
		return Actor{}, refuse("source outside allowed-from")
	}
	// The API service's own allowed-from holds a token too, as the web service's holds a login.
	if !e.WebServiceFrom("api", src) {
		return Actor{}, refuse("source outside the API service's allowed-from")
	}
	a := tokenActor(cfg, g, user.Get("name").Str(), name, row)
	a.Source = login.SourceString(src)
	a.Local = local
	l.mu.Lock()
	u := l.use[id]
	if u == nil {
		u = &tokenUse{}
		l.use[id] = u
	}
	u.LastUsed, u.LastUsedFrom = now, a.Source
	l.dirty = true
	e.saveTokens(l, false)
	l.mu.Unlock()
	return a, nil
}

// tokenActor is the token's rights: its scope within its group's path rules, and its permissions
// within its group's.
func tokenActor(cfg *schema.Config, g auth.Group, user, name string, row schema.Row) Actor {
	scope := auth.Group{Name: "token", Perms: map[string]bool{}}
	for _, it := range row.Get("scope").Items() {
		if r, ok := auth.ParseRule(it.Str()); ok {
			scope.Rules = append(scope.Rules, r)
		}
	}
	a := Actor{User: user, Group: g.Name, Via: "api", Token: user + "/" + name, TokenID: row.Get("token-id").Str(), Perms: map[Perm]bool{PermRead: true}, Scope: scope.Rules}
	for _, r := range scope.Rules {
		for _, v := range r.Verbs {
			if v == auth.Write {
				a.Perms[PermWrite] = true
			}
		}
	}
	for _, it := range row.Get("permissions").Items() {
		if p := it.Str(); p != auth.PermShell && p != auth.PermDNSRaw && g.Perms[p] {
			a.Perms[Perm(p)] = true
		}
	}
	// Writing under /system/user needs the user-admin permission on the token itself (A-2753): the group's
	// (g.Check) and the token's own, which is off unless the row lists it. The scope's rules are read
	// without Group.Check's clause, which a scope (it holds no permissions) could never pass.
	a.Allow = func(path, verb string) bool {
		if !g.Check(path, verb).Allowed || !scope.CheckRules(path, verb).Allowed {
			return false
		}
		return verb != auth.Write || !(path == system.UserPath || strings.HasPrefix(path, system.UserPath+"/")) || a.Perms[PermUserAdmin]
	}
	return a
}

// tokenReject is a refusal that has already been counted or does not count: it audits and returns.
func (e *Engine) tokenReject(id string, src netip.Addr, reason string) error {
	e.auditTokenRefused(id, src.String(), reason, false)
	return &TokenRefusal{Reason: reason}
}

// tokenRefused waits a second, counts the refusal toward the source's lockout, audits it, and returns
// the refusal.
func (e *Engine) tokenRefused(id, source, reason string, lo login.Lockout, src netip.Addr) error {
	e.opts.Sleep(time.Second)
	l := e.tokens()
	now := e.now()
	_, cfg := e.Running()
	_, known := tokenRow(cfg, id)
	l.mu.Lock()
	l.prune(now, lo)
	if src.IsValid() {
		key := login.SourceKey(src, lo.IPv6Prefix)
		if _, have := l.failures[key]; !have && len(l.failures) >= maxTokenSources {
			// Full of live entries: this source is not remembered, and the web process's rate limit holds it.
			goto audit
		}
		recent := l.failures[key][:0:0]
		for _, t := range l.failures[key] {
			if lo.Window <= 0 || now.Sub(t) < lo.Window {
				recent = append(recent, t)
			}
		}
		recent = append(recent, now)
		l.failures[key] = recent
		if lo.Threshold > 0 && len(recent) >= lo.Threshold {
			l.locked[key] = now.Add(lo.Duration)
			l.failures[key] = nil
		}
	}
audit:
	if id != "" && known { // only a token that exists keeps use, or a guessed id would grow the state
		u := l.use[id]
		if u == nil {
			u = &tokenUse{}
			l.use[id] = u
		}
		u.Refused++
		u.LastRefusedAt, u.LastRefusedSrc = now, source
		l.dirty = true
		e.saveTokens(l, false)
	}
	l.mu.Unlock()
	e.auditTokenRefused(id, source, reason, true)
	return &TokenRefusal{Reason: reason}
}

// auditTokenRefused writes token.refused, at most once a minute for each source, with a count of those
// left out since, so a flood can't fill the log.
func (e *Engine) auditTokenRefused(id, source, reason string, counted bool) {
	l := e.tokens()
	now := e.now()
	// One entry a minute for each source, an IPv6 source counted by its prefix as the lockout counts it, so
	// one host moving within its /64 cannot write an entry for every address. What is
	// recorded of a source is its address, cut to a bounded size.
	key := auditSourceKey(source, e.tokenLockout(cfgOf(e)).IPv6Prefix)
	source = auditBound(source, 64)
	l.mu.Lock()
	if last, ok := l.auditedAt[key]; ok && now.Sub(last) < time.Minute {
		l.suppress[key]++
		l.mu.Unlock()
		return
	}
	// The table is bounded: when it is full of live marks the sweep is run at most once a second, and a
	// source that still has no room is written under one shared key, so the table never grows past its
	// cap and a flood does not sweep it on every refusal.
	if _, have := l.auditedAt[key]; !have && len(l.auditedAt) >= maxTokenSources {
		if now.Sub(l.sweptAt) >= time.Second {
			l.sweptAt = now
			l.pruneAudit(now)
		}
		if len(l.auditedAt) >= maxTokenSources {
			key = manySourcesKey
			l.manySources++
			if last, ok := l.auditedAt[key]; ok && now.Sub(last) < time.Minute {
				l.suppress[key]++
				l.mu.Unlock()
				return
			}
		}
	}
	more := l.suppress[key]
	l.auditedAt[key], l.suppress[key] = now, 0
	l.mu.Unlock()
	if !e.unauthAllow(source) {
		return // counted in the minute's summary
	}
	d := "reason: " + auditBound(reason, 200)
	if id != "" {
		d += "; token fwt_" + id
	}
	if more > 0 {
		d += fmt.Sprintf("; %d more from this source in the last minute were not recorded one by one", more)
	}
	e.mustAudit(store.AuditEntry{Event: "token.refused", User: "-", Via: "api", Source: source, Result: "denied", Detail: d})
}

// maxTokenSources bounds each per-source table of the ledger. Entries expire on their own, so it is reached
// only by a flood from that many sources at once.
var maxTokenSources = 50000

// manySourcesKey stands for every source that finds the audit table full: they share one entry a minute.
const manySourcesKey = "(many sources)"

func cfgOf(e *Engine) *schema.Config { _, c := e.Running(); return c }

// auditSourceKey is the key the refusal audit limit counts a source by.
func auditSourceKey(source string, v6bits int) string {
	a, err := netip.ParseAddr(strings.TrimSpace(source))
	if err != nil {
		return "(unreadable)"
	}
	return login.SourceKey(a, v6bits)
}

// prune drops what has expired: refusals out of the window, lockouts that ended, audit marks older than
// the minute they limit. It runs on every refusal, but sweeps the tables only when they are large.
func (l *tokenLedger) prune(now time.Time, lo login.Lockout) {
	if len(l.failures) < 256 && len(l.locked) < 256 {
		return
	}
	for k, ts := range l.failures {
		if len(ts) == 0 || lo.Window > 0 && now.Sub(ts[len(ts)-1]) >= lo.Window {
			delete(l.failures, k)
		}
	}
	for k, until := range l.locked {
		if !now.Before(until) {
			delete(l.locked, k)
		}
	}
}

// pruneAudit drops the audit marks older than a minute, and the counts beside them.
func (l *tokenLedger) pruneAudit(now time.Time) {
	for k, t := range l.auditedAt {
		if now.Sub(t) >= time.Minute {
			delete(l.auditedAt, k)
			delete(l.suppress, k)
		}
	}
}

// clearTokenLockouts lifts every source lockout on the API token path, and forgets the refusals counting
// toward one, for the clear-lockouts action: the login state it clears holds the users' lockouts only. out
// is the action's own answer (users cleared in "cleared"); it is returned with the sources cleared too, and
// "cleared" the total.
func (e *Engine) clearTokenLockouts(out map[string]any) map[string]any {
	l := e.tokens()
	now := e.now()
	l.mu.Lock()
	sources := 0
	for _, until := range l.locked {
		if now.Before(until) {
			sources++
		}
	}
	l.locked = map[string]time.Time{}
	l.failures = map[string][]time.Time{}
	l.mu.Unlock()
	if out == nil {
		out = map[string]any{}
	}
	users, _ := out["cleared"].(int)
	out["cleared"] = users + sources
	out["cleared-users"] = users
	out["cleared-token-sources"] = sources
	return out
}

// tokenStatus is a token row's status: whether it works, and use. Never the secret.
func (e *Engine) tokenStatus(cfg *schema.Config, id string) map[string]any {
	row, _ := cfg.Row(system.TokenPath, id)
	tid := row.Get("token-id").Str()
	now := e.now()
	out := map[string]any{"token": row.Get("secret").Str() != "", "id": "", "state": "active", "expires-after": "never",
		"last-used": "", "last-used-from": "", "refused-uses": 0, "last-refused-from": ""}
	if tid != "" {
		out["id"] = system.TokenPrefix + tid
	}
	state := "active"
	ref := row.Get("secret").Str()
	switch why := e.secrets.RetiredReason(ref); {
	case ref == "":
		state = "no-secret"
	case why == store.RetiredRevoked:
		state = "revoked"
	case why != "":
		state = "no-secret"
	case row.Get("disabled").Bool():
		state = "disabled"
	}
	if exp := row.Get("expires").Str(); exp != "unlimited" && exp != "" {
		if t, err := time.Parse(time.RFC3339, exp); err == nil {
			if !now.Before(t) {
				out["expires-after"] = "expired"
				if state == "active" {
					state = "expired"
				}
			} else {
				out["expires-after"] = schema.FormatDuration(t.Sub(now).Truncate(time.Minute))
			}
		}
	}
	if state == "active" {
		if user, ok := cfg.Row(system.UserPath, row.Get("user").Str()); !ok || user.Get("disabled").Bool() {
			state = "user-disabled"
		} else if g, ok := auth.Resolve(cfg, user.Get("group").Str()); !ok || !g.CanLogIn("api") {
			state = "channel-refused"
		}
	}
	out["state"] = state
	l := e.tokens()
	l.mu.Lock()
	if u := l.use[tid]; u != nil {
		if !u.LastUsed.IsZero() {
			out["last-used"], out["last-used-from"] = u.LastUsed.UTC().Format(time.RFC3339), u.LastUsedFrom
		}
		out["refused-uses"], out["last-refused-from"] = u.Refused, u.LastRefusedSrc
	}
	l.mu.Unlock()
	// The per-token request rate's refusals since the core started (A-5711).
	n, last := e.tokenRateStatus(tid)
	out["rate-limited-requests"] = n
	if !last.IsZero() {
		out["last-rate-limited-at"] = last.UTC().Format(time.RFC3339)
	}
	return out
}

// tokenAlarms raises token-expiring:<user>/<name> and token-expired:<user>/<name> for tokens in use,
// and clears the ones that no longer apply (A-1492).
func (e *Engine) tokenAlarms() {
	_, cfg := e.Running()
	now := e.now()
	want := map[string]string{}
	for _, r := range cfg.Rows(system.TokenPath) {
		exp := r.Get("expires").Str()
		if exp == "unlimited" || exp == "" || r.Get("disabled").Bool() {
			continue
		}
		t, err := time.Parse(time.RFC3339, exp)
		if err != nil {
			continue
		}
		u, _ := cfg.Row(system.UserPath, r.Get("user").Str())
		name := u.Get("name").Str() + "/" + r.Get("name").Str()
		switch {
		case !now.Before(t):
			want["token-expired:"+name] = "the token " + name + " expired on " + t.Format("2006-01-02") + " and is refused: remove it, or make a new one"
		case t.Sub(now) < tokenExpiring:
			want["token-expiring:"+name] = "the token " + name + " expires on " + t.Format("2006-01-02") + ": rotate it or extend its expiry before then"
		}
	}
	for _, a := range e.Alarms() {
		if strings.HasPrefix(a.Kind, "token-expiring:") || strings.HasPrefix(a.Kind, "token-expired:") {
			if _, ok := want[a.Kind]; !ok {
				e.clearAlarm(a.Kind)
			}
		}
	}
	kinds := make([]string, 0, len(want))
	for k := range want {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		e.raiseAlarm(k, want[k])
	}
}

// tokenFields completes a token row's fields when it is added: the public id and creation time are the
// box's, a duration for expires becomes a date counted from now, and an unset expires gets the default
// the same way. On a change a duration is counted from now.
func (e *Engine) tokenFields(fields map[string]any, adding bool) (map[string]any, error) {
	out := make(map[string]any, len(fields)+3)
	for k, v := range fields {
		out[k] = v
	}
	// A client giving token-id or created is refused before this, from the fields' computed flag.
	if adding {
		id, err := system.NewTokenID()
		if err != nil {
			return nil, errors.New("a token id couldn't be made")
		}
		out["token-id"], out["created"] = id, e.now().UTC().Format(time.RFC3339)
		if _, set := out["expires"]; !set {
			out["expires"] = "90d"
		}
	}
	if s, ok := out["expires"].(string); ok && s != "" && s != "unlimited" {
		if d, err := schema.ParseDuration(s); err == nil {
			out["expires"] = e.now().Add(d).UTC().Format(time.RFC3339)
		}
	}
	return out, nil
}

// tokenWriteAllowed is SECUSER-3: a user may make, change, rotate and revoke the tokens of their own
// account without user-admin, within their own group. Everything else needs the write path rule and
// user-admin as for any /system/user row. It returns nil when allowed.
func (e *Engine) tokenWriteAllowed(a Actor, cfg *schema.Config, tokenUserID string) error {
	if err := a.require(PermWrite, system.TokenPath); err != nil {
		return err
	}
	if a.Allow == nil {
		return nil
	}
	if a.Allow(system.TokenPath, string(PermWrite)) {
		return nil
	}
	// The path rule failed. If it failed only for the user-admin clause, and the row is the actor's own,
	// the rule's other half is checked without it.
	if u, ok := cfg.Row(system.UserPath, tokenUserID); ok && u.Get("name").Str() == a.User && a.AllowPlain != nil &&
		a.AllowPlain(system.TokenPath, string(PermWrite)) {
		return nil
	}
	return refuse(ErrForbidden, "E-PERM", "permission", system.TokenPath,
		fmt.Sprintf("user %q's group doesn't allow write on %s: that needs the user-admin permission, except for your own tokens", a.User, system.TokenPath))
}

// tokenAction is rotate and revoke (A-1492). Both retire the old secret at once with no commit; rotate
// then puts the new one in place through a commit of the box's own and shows the token once.
func (e *Engine) tokenAction(ctx context.Context, a Actor, selector, name string, args map[string]any) (map[string]any, error) {
	o := e.reg.Object(system.TokenPath)
	_, cfg := e.Running()
	row, ok := schema.FindRow(o, cfg, selector)
	// A new secret is a new way to log in as the user: never a token's to make (A-2260).
	if name == "rotate" {
		if err := refuseToken(a, system.TokenPath, "rotate"); err != nil {
			return nil, err
		}
	}
	// Before the row is looked at, so someone who may not read tokens is answered the same for a token
	// that is there and one that is not.
	if err := a.requirePath(PermRead, system.TokenPath); err != nil {
		return nil, err
	}
	if !ok {
		return nil, refuse(ErrNotFound, "E-ROW", "row", system.TokenPath, "no token "+selector)
	}
	if err := e.tokenWriteAllowed(a, cfg, row.Get("user").Str()); err != nil {
		return nil, err
	}
	old := row.Get("secret").Str()
	en := a.entry("token." + name)
	en.Path = system.TokenPath + " " + row.Get("name").Str()
	userRow, _ := cfg.Row(system.UserPath, row.Get("user").Str())
	// Another user's tokens need a group that holds what theirs gives (A-2261).
	if err := e.refuseEscalation(a, cfg, userRow, en); err != nil {
		return nil, err
	}
	en.Detail = fmt.Sprintf("id fwt_%s, user %s", row.Get("token-id").Str(), userRow.Get("name").Str())
	// A new secret from a web session is a login that outlives the session, the second factor and a password
	// change: the session gives its current password, as for a new token row (A-3934).
	if name == "rotate" && e.webChecked(a) {
		if err := e.requireCurrentPassword(a, a.User, args, en); err != nil {
			return nil, err
		}
	}
	fail := func(err error) (map[string]any, error) {
		en.Result = "failed"
		e.mustAudit(en)
		return nil, err
	}
	switch name {
	case "revoke":
		if old != "" {
			if err := e.secrets.Retire(old, store.RetiredRevoked); err != nil {
				return fail(refuse(ErrConflict, "E-TOKEN-9", "retire", system.TokenPath, "the retired set can't be written, so the token still works: "+err.Error()))
			}
		}
		en.Result = "success"
		e.mustAudit(en)
		out := map[string]any{"revoked": true, "id": system.TokenPrefix + row.Get("token-id").Str()}
		// The row is disabled as well, by a commit of the box's own: it is what carries the retired set
		// to the other box of a pair. The revoke already holds without it.
		if !row.Get("disabled").Bool() {
			if _, err := e.SystemCommit(ctx, "system", []SystemRow{{Path: system.TokenPath, ID: row.ID, Fields: map[string]any{"disabled": true}}},
				"token "+row.Get("name").Str()+" revoked", false); err != nil {
				out["note"] = "The token is revoked here. Disabling its row did not commit, so a paired box learns of it with the next commit: " + err.Error()
			}
		}
		return out, nil
	case "rotate":
		secret, err := system.NewTokenSecret()
		if err != nil {
			return fail(errors.New("a secret couldn't be made"))
		}
		hash, _ := system.TokenHash(secret)
		ref, err := e.secrets.Put(hash)
		if err != nil {
			return fail(errors.New("the secret store can't be written"))
		}
		if old != "" {
			if err := e.secrets.Retire(old, store.RetiredRotated); err != nil {
				return fail(refuse(ErrConflict, "E-TOKEN-9", "retire", system.TokenPath, "the retired set can't be written, so the old secret still works: "+err.Error()))
			}
		}
		if _, err := e.SystemCommit(ctx, "system", []SystemRow{{Path: system.TokenPath, ID: row.ID, Fields: map[string]any{"secret": map[string]any{"secret-ref": ref}}}},
			"token "+row.Get("name").Str()+" rotated", false); err != nil {
			return fail(fmt.Errorf("the old secret is retired but the new one could not be put in place: %w", err))
		}
		en.Result = "success"
		e.mustAudit(en)
		return map[string]any{"token": system.TokenString(row.Get("token-id").Str(), secret), "id": system.TokenPrefix + row.Get("token-id").Str(),
			"note": "Shown once. The old secret no longer works."}, nil
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", system.TokenPath, "this object has no such action")
}

// tokenUserOf is the user a token row belongs to, as the running config or the candidate's view has it.
func (e *Engine) tokenUserOf(candID string, a Actor, selector string) string {
	o := e.reg.Object(system.TokenPath)
	_, cfg := e.Running()
	if r, ok := schema.FindRow(o, cfg, selector); ok {
		return r.Get("user").Str()
	}
	if c, err := e.candidate(a, candID); err == nil {
		// view needs the candidate's lock, as it keeps the merged view on it (A-2095).
		c.mu.Lock()
		view, _, _, err := e.view(c)
		c.mu.Unlock()
		if err == nil {
			if r, ok := schema.FindRow(o, view, selector); ok {
				return r.Get("user").Str()
			}
		}
	}
	return ""
}

// tokenWriteCheck checks a write to /system/user/api-token for a row of the user userSel (a name or an
// id, as a request gives it, or the stored id): the actor's own tokens need no user-admin.
func (e *Engine) tokenWriteCheck(a Actor, candID, userSel string) error {
	uo := e.reg.Object(system.UserPath)
	_, cfg := e.Running()
	if r, ok := schema.FindRow(uo, cfg, userSel); ok {
		return e.tokenWriteAllowed(a, cfg, r.ID)
	}
	if c, err := e.candidate(a, candID); err == nil {
		c.mu.Lock()
		view, _, _, err := e.view(c)
		c.mu.Unlock()
		if err == nil {
			if r, ok := schema.FindRow(uo, view, userSel); ok {
				return e.tokenWriteAllowed(a, view, r.ID)
			}
		}
	}
	// No such user: the usual rule, and the commit says the user is wrong.
	return a.requirePath(PermWrite, system.TokenPath)
}

// TokenMisuse refuses a request that carried a token where one isn't taken (a query string, a cookie)
// or none that parses, counting it against the source like any refused use.
func (e *Engine) TokenMisuse(source, reason string) error {
	_, cfg := e.Running()
	lo := e.tokenLockout(cfg)
	src, err := netip.ParseAddr(strings.TrimSpace(source))
	if err != nil {
		return e.tokenRefused("", source, reason, lo, netip.Addr{})
	}
	return e.tokenRefused("", login.SourceString(src), reason, lo, src.Unmap())
}

// zoneResolver is how a link-local source's zone is turned into an interface (A-5650).
func (e *Engine) zoneResolver() system.ZoneResolver {
	if e.opts.ZoneIndex != nil {
		return e.opts.ZoneIndex
	}
	return system.HostZone
}
