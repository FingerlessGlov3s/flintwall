package commit

import (
	"net/netip"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// userRowID is the id of the user row with a name, or empty.
func userRowID(cfg *schema.Config, name string) string {
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == name {
			return r.ID
		}
	}
	return ""
}

// endStaleWebSessions ends the web sessions that the commit which made next the running config left
// without a footing: the user's password was changed (the session that changed it is spared,
// and so is the one the password action names), the user's row is gone or is a different one under the
// same name, the user is disabled, the user's group no longer lets the web channel in, or the web
// service's allowed-from no longer holds the session's source. Rights are read on every request, so
// this is about a stolen cookie outliving the reason it was valid.
func (e *Engine) endStaleWebSessions(prev, next *schema.Config, acting string) {
	type victim struct{ id, user, why string }
	var vs []victim
	e.guardMu.Lock()
	spared := e.sparedBy
	for id, s := range e.sessions {
		if s.Via != "web" || !s.Recorded {
			continue
		}
		why := e.webSessionStale(prev, next, s)
		if why == "password changed" && (id == acting || id == spared[s.User]) {
			continue
		}
		if why != "" {
			vs = append(vs, victim{id, s.User, why})
		}
	}
	e.guardMu.Unlock()
	for _, v := range vs {
		e.endWebSession(v.id, v.user, "ended by a commit: "+v.why)
	}
}

// webSessionStale says why a web session no longer stands under next, or "".
func (e *Engine) webSessionStale(prev, next *schema.Config, s *Session) string {
	if s.UserID == "" {
		return ""
	}
	row, ok := next.Row(system.UserPath, s.UserID)
	if !ok || row.Get("name").Str() != s.User {
		return "the user was removed or replaced"
	}
	if row.Get("disabled").Bool() {
		return "the user was disabled"
	}
	if g, ok := auth.Resolve(next, row.Get("group").Str()); !ok || !g.CanLogIn("web") {
		return "the user's group no longer allows the web channel"
	}
	if src, err := netip.ParseAddr(s.Source); err == nil && !e.webFromIn(next, src) {
		return "the web service's allowed-from no longer holds the source"
	}
	// The user's own allowed-address, which a login from this source is held to as well.
	if src, err := netip.ParseAddr(s.Source); err == nil {
		var ps []string
		for _, it := range row.Get("allowed-address").Items() {
			ps = append(ps, it.Str())
		}
		if !login.InPrefixes(src.Unmap().WithZone(""), ps) {
			return "the user's allowed-address no longer holds the source"
		}
	}
	// A second factor the session was never asked for: it is made again by a login.
	if s.SecondFactor == "" && userNeedsTOTP(next, row) {
		return "a second factor is now required"
	}
	if old, ok := prev.Row(system.UserPath, s.UserID); ok && old.Get("password").Str() != row.Get("password").Str() {
		return "password changed"
	}
	return ""
}

// webFromIn is WebServiceFrom against a given config.
func (e *Engine) webFromIn(cfg *schema.Config, src netip.Addr) bool {
	r, ok := cfg.Row(system.WebServicePath, schema.SingletonID)
	if !ok || len(r.Get("allowed-from").Items()) == 0 {
		return true
	}
	var ps []string
	for _, it := range r.Get("allowed-from").Items() {
		ps = append(ps, it.Str())
	}
	if login.InPrefixes(src, ps) {
		return true
	}
	if e.opts.SourceAliasHas != nil {
		for _, it := range r.Get("allowed-from").Items() {
			if e.opts.SourceAliasHas(cfg, it.Str(), src.Unmap().WithZone("")) {
				return true
			}
		}
	}
	return false
}

// sparePasswordSession names the session whose set-password is under way, so the commit it makes keeps
// that session. The returned function clears it.
func (e *Engine) sparePasswordSession(user, session string) func() {
	e.guardMu.Lock()
	if e.sparedBy == nil {
		e.sparedBy = map[string]string{}
	}
	e.sparedBy[user] = session
	e.guardMu.Unlock()
	return func() {
		e.guardMu.Lock()
		delete(e.sparedBy, user)
		e.guardMu.Unlock()
	}
}
