package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Server is the web process's HTTP side: one handler for the HTTPS listeners and one for the
// redirect listener. The settings change under it (Apply) without a restart.
type Server struct {
	Core     *Core
	Counters *Counters
	Rate     *Rate
	Log      *slog.Logger
	Now      func() time.Time
	// Docs is the docs site the image carries, nil when it carries none (A-4373).
	Docs *Docs

	st atomic.Pointer[state]

	flightMu sync.Mutex
	flight   map[string]int // requests in progress per source
}

// maxInFlight is how many requests one source may have in progress at once. They all wait on the core,
// which has one socket and one uid for every web request, so a burst from one source (HTTP/2 lets 16
// connections carry 1,600 streams) must not fill it. A held-open request has its own, smaller
// number (maxHeldOpen).
var maxInFlight = 48

// maxHeldOpen is how many requests on held-open routes (a watch, an attach, a shell, a streamed action) one
// source may have at once. Each is a connection kept for as long as its client stays, so the number is small.
var maxHeldOpen = 16

// maxSourceSockets is how many event sockets and terminals one source may have open or opening at once, over
// every cookie it sends: eight sessions' worth, so several administrators behind one address (or one gateway)
// do not use each other's up, and a client that makes up cookies is stopped at this number.
var maxSourceSockets = 32

// enter counts a request in, or says the source has too many.
func (s *Server) enter(key string, limit int) (func(), bool) {
	s.flightMu.Lock()
	defer s.flightMu.Unlock()
	if s.flight == nil {
		s.flight = map[string]int{}
	}
	if s.flight[key] >= limit {
		return nil, false
	}
	s.flight[key]++
	return func() {
		s.flightMu.Lock()
		if s.flight[key]--; s.flight[key] <= 0 {
			delete(s.flight, key)
		}
		s.flightMu.Unlock()
	}, true
}

type state struct {
	S     Settings
	Hosts *HostSet
	HSTS  string
}

// NewServer makes a server with the safe settings: nothing is allowed until Apply gives it names.
func NewServer(core *Core, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{Core: core, Counters: &Counters{}, Log: log, Now: time.Now}
	s.Rate = NewRate(func() time.Time { return s.Now() })
	s.Apply(Settings{})
	return s
}

// Apply takes new settings. The next request sees them; one in flight finishes as it began.
func (s *Server) Apply(set Settings) {
	set.Defaults()
	st := &state{S: set, Hosts: NewHostSet(set.Hosts)}
	if set.HSTS {
		st.HSTS = HSTSValue(set.HSTSMaxAge)
	}
	s.st.Store(st)
}

// Settings is the settings in force.
func (s *Server) Settings() Settings { return s.st.Load().S }

// Hosts is the Host check's names, for the status.
func (s *Server) Hosts() []string { return s.st.Load().Hosts.List() }

// ConnLimits is the web service's connection limits, for a listener to read at each accept.
func (s *Server) ConnLimits() ConnLimits { return s.ConnLimitsFor("web") }

// ServiceConnLimits is one service's connection limits: its max-connections, and its per-source limit held
// to a sixteenth of that (A-1984).
func ServiceConnLimits(v ServiceValues, v6bits int) ConnLimits {
	per := v.PerSourceMax
	if share := v.MaxConnections / perSourceShare; v.MaxConnections > 0 && (per <= 0 || per > share) {
		per = max(share, 4)
	}
	return ConnLimits{Max: v.MaxConnections, PerSource: per, IPv6Bits: v6bits}
}

// ConnLimitsFor is the connection limits for a service ("web" or "api"), or for a socket both share ("").
// A shared socket is held at accept to the larger of the two services' limits, as which service a
// connection is for is not known until it carries a request; each request is then held to its own
// service's limits by Claim (A-1565). With one service on, a socket is that service's alone.
func (s *Server) ConnLimitsFor(svc string) ConnLimits {
	set := s.st.Load().S
	if svc == "" {
		svc = sharedService(set)
	}
	if svc != "" {
		return ServiceConnLimits(set.Values(svc), set.IPv6Prefix)
	}
	w, a := ServiceConnLimits(set.Web(), set.IPv6Prefix), ServiceConnLimits(set.API, set.IPv6Prefix)
	return ConnLimits{Max: max(w.Max, a.Max), PerSource: max(w.PerSource, a.PerSource), IPv6Bits: set.IPv6Prefix}
}

// sharedService is the one service a socket marked for neither is used by, or "" when both are on and it
// is used by both.
func sharedService(set Settings) string {
	switch {
	case set.WebEnabled && set.APIEnabled:
		return ""
	case set.APIEnabled:
		return "api"
	}
	return "web"
}

// requestService is the service a request is for (A-1565): every request on a socket only one service
// uses is that service's; on a shared socket, one with a bearer token or to the MCP path is the API's, and
// anything else the web service's. It decides whose limits and request log a request is held to.
func requestService(r *http.Request, apiOnly, webOnly bool) string {
	switch {
	case apiOnly:
		return "api"
	case webOnly:
		return "web"
	case r.URL.Path == MCPPath || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		return "api"
	}
	return "web"
}

// svcKey is the request context's key for the service a request is for, which the handler sets.
type svcKey struct{}

// serviceOf is the service a request is for, as the handler decided it, or as its own shape says.
func serviceOf(r *http.Request) string {
	if svc, ok := r.Context().Value(svcKey{}).(string); ok {
		return svc
	}
	return requestService(r, false, false)
}

func (s *Server) logRefused(st *state, r *http.Request, why string) {
	s.logRefusedFor(st, serviceOf(r), r, why)
}

// logRefusedFor logs a refusal as the service's request-log says.
func (s *Server) logRefusedFor(st *state, svc string, r *http.Request, why string) {
	if st.S.Values(svc).RequestLog == "none" {
		return
	}
	s.Log.Info("refused", "topic", "web", "service", svc, "reason", why, "method", r.Method, "path", r.URL.Path, "from", r.RemoteAddr)
}

func (s *Server) logAll(st *state, svc string, r *http.Request, status int) {
	if st.S.Values(svc).RequestLog == "all" {
		s.Log.Info("request", "topic", "web", "service", svc, "method", r.Method, "path", r.URL.Path, "status", status, "from", r.RemoteAddr)
	}
}

// statusWriter notes the status a handler gave, for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// HTTPS is the handler for the HTTPS listeners.
func (s *Server) HTTPS() http.Handler { return s.httpsHandler(false) }

// httpsHandler is HTTPS for one socket. On an API-only socket the web service is not there, whatever
// it is set to elsewhere: a session cookie is not taken, and a page is not served.
func (s *Server) httpsHandler(apiOnly bool) http.Handler { return s.httpsHandlerFor(apiOnly, false) }

// httpsHandlerFor is httpsHandler for a socket that may also be web-only: the API service is not on it, so
// a bearer token is refused there.
func (s *Server) httpsHandlerFor(apiOnly, webOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.st.Load()
		SecurityHeaders(w.Header(), st.HSTS)
		svc := requestService(r, apiOnly, webOnly)
		r = r.WithContext(context.WithValue(r.Context(), svcKey{}, svc))
		sw := &statusWriter{ResponseWriter: w}
		if s.claim(sw, r, st, svc, apiOnly, webOnly) {
			s.serveHTTPS(sw, r, st, apiOnly, webOnly)
		}
		s.logAll(st, svc, r, sw.status)
	})
}

// claimKey is the request context's key for the connection's claimer, which ConnContext puts there.
type claimKey struct{}

// claim holds a request on a socket both services share to its own service's connection limits (A-1565):
// the first request for a service on a connection counts the connection for that service, and one over the
// service's limits is refused with 503, the connection left uncounted for it. A socket of one service
// counted the connection at accept. It says whether the request may go on.
func (s *Server) claim(w http.ResponseWriter, r *http.Request, st *state, svc string, apiOnly, webOnly bool) bool {
	if apiOnly || webOnly || sharedService(st.S) != "" {
		return true
	}
	cl, ok := r.Context().Value(claimKey{}).(claimer)
	if !ok || cl.Claim(svc, s.ConnLimitsFor(svc)) {
		return true
	}
	s.Counters.conns(svc)
	s.logRefusedFor(st, svc, r, "connection-limit")
	w.Header().Set("Retry-After", "2")
	w.Header().Set("Connection", "close")
	plain(w, http.StatusServiceUnavailable, "Busy", "Too many connections to this service are open. Try again in a moment.")
	return false
}

func plain(w http.ResponseWriter, status int, title, msg string) {
	render(w, status, "plain", pageData{Title: title, Message: msg})
}

func (s *Server) serveHTTPS(w http.ResponseWriter, r *http.Request, st *state, apiOnly, webOnly bool) {
	src, ok := RemoteSource(r.RemoteAddr)
	if !ok {
		plain(w, http.StatusBadRequest, "Bad request", "The address of this connection could not be read.")
		return
	}
	if !st.Hosts.Allows(r.Host) {
		s.Counters.Host.Add(1)
		s.logRefused(st, r, "host")
		plain(w, http.StatusMisdirectedRequest, "Unknown name", "This name is not one the box answers to. Use its address or host name.")
		return
	}
	// A request held open by design is counted too, against a smaller number of its own, so a source that
	// makes its requests look held open is still held to a share.
	{
		key, limit := SourceKey(src, st.S.IPv6Prefix), maxInFlight
		if heldOpen(r) {
			key, limit = "held "+key, maxHeldOpen
		}
		// A web session's sockets are counted for the session, not the source, so two administrators behind one
		// address do not use each other's up. The source's connection share still holds them.
		// The cookie's value is the client's own and nobody has checked it: a source that sends a new value with
		// each request would be a new session each time. So the source is held to its own number of sockets
		// first, whatever cookies it sends, and the session's count is the finer share inside it.
		var leaveSource func()
		if kind := socketRoute(r); kind != "" {
			l, ok := s.enter("sockets "+SourceKey(src, st.S.IPv6Prefix), maxSourceSockets)
			if !ok {
				s.Counters.conns(serviceOf(r))
				s.logRefused(st, r, "busy")
				w.Header().Set("Retry-After", "2")
				plain(w, http.StatusServiceUnavailable, "Busy", "Too many sockets from this address are open. Try again in a moment.")
				return
			}
			leaveSource = l
			c, _ := r.Cookie(CookieName)
			sum := sha256.Sum256([]byte(c.Value))
			key, limit = "socket "+kind+" "+hex.EncodeToString(sum[:8]), maxSessionSockets
		}
		leave, ok := s.enter(key, limit)
		if !ok {
			if leaveSource != nil {
				leaveSource()
			}
			s.Counters.conns(serviceOf(r))
			s.logRefused(st, r, "busy")
			w.Header().Set("Retry-After", "2")
			plain(w, http.StatusServiceUnavailable, "Busy", "Too many requests from this address are in progress. Try again in a moment.")
			return
		}
		defer leave()
		if leaveSource != nil {
			defer leaveSource()
		}
	}
	webOn := st.S.WebEnabled && !apiOnly
	// The MCP endpoint exists only on an API listener with mcp on; anywhere else it is an ordinary
	// unknown path, with nothing to say it could be there (A-5601).
	isMCP := r.URL.Path == MCPPath
	if isMCP && (!st.S.MCPEnabled || !st.S.APIEnabled || webOnly) {
		plain(w, http.StatusNotFound, "Not found", "There is nothing at this address.")
		return
	}
	bearer := strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
	cookie, _ := r.Cookie(CookieName)
	if bearer && cookie != nil {
		plain(w, http.StatusBadRequest, "Bad request", "Send a bearer token or a session cookie, not both.")
		return
	}
	if (!safeMethod(r.Method) || strings.EqualFold(r.Header.Get("Upgrade"), "websocket")) && !SameOrigin(r) {
		s.Counters.Origin.Add(1)
		s.logRefused(st, r, "origin")
		plain(w, http.StatusForbidden, "Refused", "This request did not come from this page.")
		return
	}
	switch {
	case bearer:
		s.serveAPI(w, r, st, src, webOnly)
		return
	case isMCP:
		// MCP takes a bearer token and nothing else: a session cookie is no credential here.
		w.Header().Set("WWW-Authenticate", "Bearer")
		plain(w, http.StatusUnauthorized, "Unauthorised", "Send a bearer token.")
		return
	case !webOn && cookie != nil && strings.HasPrefix(r.URL.Path, "/rest/"):
		plain(w, http.StatusNotFound, "Not found", "The web service is not enabled.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/rest/") {
		if !webOn {
			w.Header().Set("WWW-Authenticate", "Bearer")
			plain(w, http.StatusUnauthorized, "Unauthorised", "Send a bearer token.")
			return
		}
		s.serveREST(w, r, st, src, cookie)
		return
	}
	if serveIcon(w, r) {
		return
	}
	if !webOn {
		plain(w, http.StatusNotFound, "Not found", "The web service is not enabled.")
		return
	}
	if r.URL.Path == "/page.css" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		io.WriteString(w, pageCSS)
		return
	}
	// The box's own copy of the docs, when the image has one (A-4373).
	if s.serveDocs(w, r, cookie) {
		return
	}
	// The interface's files, once there are any; "/" is then its entry, and the login page is /login.
	if serveBundle(w, r, uiFiles) {
		return
	}
	s.servePage(w, r, st, src, cookie)
}

// serveAPI is a request that carries a bearer token: the API's, only while it is enabled, and only
// under /rest/, or at MCPPath when mcp is on. A bad token counts against the source's rate.
func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr, webOnly bool) {
	mcp := r.URL.Path == MCPPath && st.S.MCPEnabled
	if webOnly || !st.S.APIEnabled || !(mcp || strings.HasPrefix(r.URL.Path, "/rest/")) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		plain(w, http.StatusUnauthorized, "Unauthorised", "The API is not enabled here.")
		return
	}
	// The API service's own login-rate, counted apart from the web service's logins: a source's bad tokens do
	// not use up its web logins, nor its failed logins its tokens (A-1565).
	key := apiRateKey(SourceKey(src, st.S.IPv6Prefix))
	if s.Rate.Blocked(key, st.S.API.LoginRate) {
		s.Counters.rate("api")
		s.logRefusedFor(st, "api", r, "rate")
		w.Header().Set("Retry-After", "60")
		plain(w, http.StatusTooManyRequests, "Too many attempts", "Too many bad tokens from this address. Wait a minute.")
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	s.proxy(w, r, st, src, func(h http.Header) { h.Set(HeaderBearer, token) }, func(status int) {
		if status == http.StatusUnauthorized {
			s.Counters.Token.Add(1)
			s.Rate.Fail(key)
			s.logRefusedFor(st, "api", r, "token")
		}
	})
}

// apiRateKey is the rate table's key for a source's bad tokens, kept apart from its failed logins.
func apiRateKey(source string) string { return "api " + source }

// serveREST is a cookie's request under /rest/.
func (s *Server) serveREST(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr, cookie *http.Cookie) {
	if cookie == nil || cookie.Value == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"log in first"}`)
		return
	}
	if !safeMethod(r.Method) && r.Header.Get(HeaderCSRF) == "" {
		s.Counters.CSRF.Add(1)
		s.logRefused(st, r, "csrf")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"missing CSRF token"}`)
		return
	}
	s.proxy(w, r, st, src, func(h http.Header) { h.Set(HeaderToken, cookie.Value) }, func(status int) {
		if status == http.StatusUnauthorized {
			http.SetCookie(w, ClearCookie())
		}
	})
}

// proxy sends a request on to the core with everything a client may not say removed and what this
// process vouches for added.
func (s *Server) proxy(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr, add func(http.Header), after func(int)) {
	out := r.Clone(r.Context())
	for _, h := range internalHeaders {
		out.Header.Del(h)
	}
	out.Header.Set(HeaderSource, src.String())
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		out.Header.Set(HeaderLocal, la.String())
	}
	add(out.Header)
	var dst http.ResponseWriter = w
	if compressible(r) {
		gw := &gzipWriter{ResponseWriter: w}
		defer gw.Close()
		dst = gw
	}
	rw := &hookWriter{ResponseWriter: dst, after: after}
	s.Core.Proxy().ServeHTTP(rw, out)
}

// hookWriter calls after once with the status the core answered, before anything is sent, so a
// 401 can clear the cookie on the same response.
type hookWriter struct {
	http.ResponseWriter
	after func(int)
	done  bool
}

func (w *hookWriter) WriteHeader(c int) {
	if !w.done {
		w.done = true
		w.after(c)
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *hookWriter) Write(b []byte) (int, error) {
	if !w.done {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *hookWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *hookWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) page(st *state) pageData {
	box := st.S.BoxName
	if box == "" {
		box = "Flintwall"
	}
	return pageData{Box: box, Banner: st.S.LoginBanner, UI: bundleLive(uiFiles)}
}

func (s *Server) loginPage(w http.ResponseWriter, st *state, status int, msg, class string) {
	d := s.page(st)
	d.Message, d.Class = msg, class
	render(w, status, "login", d)
}

// servePage is the process's own pages: the login without script, its second-factor and enrolment pages,
// logout, and the web interface's login facts.
func (s *Server) servePage(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr, cookie *http.Cookie) {
	switch {
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		s.login(w, r, st, src)
	case r.URL.Path == "/logout" && r.Method == http.MethodPost:
		s.logout(w, r, st, cookie)
	case (r.URL.Path == "/second-factor" || r.URL.Path == "/enrol" || r.URL.Path == "/confirm") && r.Method == http.MethodPost:
		s.factor(w, r, st, src, cookie)
	case r.URL.Path == "/login-info" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.loginInfo(w, r, st)
	case (r.URL.Path == "/" || r.URL.Path == "/login") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.home(w, r, st, cookie, "", "")
	default:
		plain(w, http.StatusNotFound, "Not found", "There is nothing here.")
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr) {
	// The web interface logs in with a JSON body and reads a JSON answer; the page without script posts a form
	// and is answered with a page. Both are the same check, with the same refusals (A-4243).
	asJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
	refuse := func(status int, reason, msg string) {
		if asJSON {
			loginAnswer(w, status, reason, msg)
			return
		}
		if reason == "core-down" {
			plain(w, status, "Not available", msg)
			return
		}
		s.loginPage(w, st, status, msg, "err")
	}
	key := SourceKey(src, st.S.IPv6Prefix)
	if s.Rate.Blocked(key, st.S.LoginRate) {
		s.Counters.rate("web")
		s.logRefused(st, r, "rate")
		w.Header().Set("Retry-After", "60")
		refuse(http.StatusTooManyRequests, "rate", "Too many attempts from this address. Wait a minute and try again.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var name, password string
	if asJSON {
		var body struct{ Name, Password string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			refuse(http.StatusBadRequest, "request", "That request could not be read.")
			return
		}
		name, password = body.Name, body.Password
	} else {
		if err := r.ParseForm(); err != nil {
			refuse(http.StatusBadRequest, "request", "That request could not be read.")
			return
		}
		name, password = r.PostForm.Get("name"), r.PostForm.Get("password")
	}
	if name == "" || password == "" || !userNameShaped(name) || len(password) > maxPassword {
		s.Rate.Fail(key)
		refuse(http.StatusUnauthorized, "failed", "Login failed.")
		return
	}
	local := ""
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local = la.String()
	}
	res, err := s.Core.Login(r.Context(), LoginRequest{Name: name, Password: password, Source: src.String(), Local: local})
	switch err {
	case nil:
	case ErrBusy:
		// A busy answer counts against the source too, or one source could repeat it without limit.
		s.Rate.Fail(key)
		w.Header().Set("Retry-After", "5")
		refuse(http.StatusServiceUnavailable, "busy", "The box is busy checking other logins. Try again in a moment.")
		return
	case ErrSessionsFull:
		// The name and password were right: this says only that no session can be opened now (A-4353).
		s.logRefused(st, r, "sessions-full")
		refuse(http.StatusConflict, "full", "The box already has as many web sessions as it allows. Log out of one, or wait for an idle one to end, and try again.")
		return
	case ErrCoreDown:
		refuse(http.StatusServiceUnavailable, "core-down", "The box's core isn't running: use SSH or the console.")
		return
	default:
		s.Rate.Fail(key)
		s.logRefused(st, r, "login")
		refuse(http.StatusUnauthorized, "failed", "Login failed.")
		return
	}
	http.SetCookie(w, SessionCookie(res.Token))
	if asJSON {
		// What the session still owes is the core's to say, from GET /rest/session; this says only that it exists.
		loginAnswer(w, http.StatusOK, "", "")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// loginAnswer is a login's answer to the web interface: {"ok": true}, or the refusal's reason and message. Every
// refused password, name, address and lockout is "failed", with the one message, as on the page.
func loginAnswer(w http.ResponseWriter, status int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == http.StatusOK {
		io.WriteString(w, `{"ok":true}`+"\n")
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "reason": reason})
}

// loginInfo is what the web interface shows before anyone has logged in: the box's name, the login banner,
// whether the core answers, and the box's clock, for the clock check (A-4243). Nothing about any user.
func (s *Server) loginInfo(w http.ResponseWriter, r *http.Request, st *state) {
	core := "up"
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, _, err := s.Core.Session(ctx, ""); err != nil {
		core = "down"
	}
	d := s.page(st)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"box": d.Box, "banner": d.Banner, "core": core, "time": s.Now().UTC().Format(time.RFC3339)})
}

// maxPassword is the longest password the login form takes, as its field says.
const maxPassword = 1024

// userNameShaped says a name could be a user's: the schema's pattern and length. Anything else is no
// user's name, so it is refused here, before the core is asked and before it can reach the audit log
// or the lockout state.
func userNameShaped(n string) bool {
	if len(n) == 0 || len(n) > 32 || n[0] < 'a' || n[0] > 'z' {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, st *state, cookie *http.Cookie) {
	if cookie != nil && cookie.Value != "" {
		if !csrfFormOK(r, s, cookie.Value) {
			s.Counters.CSRF.Add(1)
			s.logRefused(st, r, "csrf")
			plain(w, http.StatusForbidden, "Refused", "This request did not come from this page.")
			return
		}
		_ = s.Core.Logout(r.Context(), cookie.Value)
	}
	http.SetCookie(w, ClearCookie())
	s.loginPage(w, st, http.StatusOK, "You are logged out.", "note")
}

// csrfFormOK compares the form's token with the session's, in constant time.
func csrfFormOK(r *http.Request, s *Server, token string) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	got := r.PostForm.Get("csrf")
	v, ok, err := s.Core.Session(r.Context(), token)
	if err != nil || !ok || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(v.CSRF)) == 1
}

// home shows what the session is: the login form for none, the second-factor or enrolment page while
// one is wanted, and the signed-in page otherwise.
func (s *Server) home(w http.ResponseWriter, r *http.Request, st *state, cookie *http.Cookie, msg, class string) {
	if cookie == nil || cookie.Value == "" {
		s.loginPage(w, st, http.StatusOK, msg, class)
		return
	}
	v, ok, err := s.Core.Session(r.Context(), cookie.Value)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, "Not available", "The box's core isn't running: use SSH or the console.")
		return
	}
	if !ok {
		http.SetCookie(w, ClearCookie())
		s.loginPage(w, st, http.StatusOK, "Your session ended: the box restarted or failed over, or you were logged out.", "note")
		return
	}
	d := s.page(st)
	d.User, d.Source, d.CSRF, d.Started, d.Expires = v.User, v.Source, v.CSRF, fmtTime(v.Started), fmtTime(v.Expires)
	d.Message, d.Class = msg, class
	switch v.SecondFactor {
	case "wanted":
		render(w, http.StatusOK, "second", d)
	case "enrol":
		render(w, http.StatusOK, "enrol", d)
	default:
		render(w, http.StatusOK, "home", d)
	}
}

// factor handles the second-factor and enrolment forms by calling the core's own endpoints with the
// session, so the code is checked, counted and locked out where every other channel's is.
func (s *Server) factor(w http.ResponseWriter, r *http.Request, st *state, src netip.Addr, cookie *http.Cookie) {
	if cookie == nil || cookie.Value == "" {
		s.loginPage(w, st, http.StatusUnauthorized, "Log in first.", "err")
		return
	}
	if !csrfFormOK(r, s, cookie.Value) {
		s.Counters.CSRF.Add(1)
		s.logRefused(st, r, "csrf")
		plain(w, http.StatusForbidden, "Refused", "This request did not come from this page.")
		return
	}
	v, ok, err := s.Core.Session(r.Context(), cookie.Value)
	if err != nil || !ok {
		s.home(w, r, st, cookie, "", "")
		return
	}
	call := func(path string, body any) (int, map[string]any) {
		return s.Core.Rest(r.Context(), cookie.Value, v.CSRF, src.String(), http.MethodPost, path, body)
	}
	action := "/rest/system/user/" + url.PathEscape(v.User) + "/action/"
	switch r.URL.Path {
	case "/second-factor":
		status, _ := call("/rest/session/second-factor", map[string]any{"code": r.PostForm.Get("code")})
		if status != http.StatusOK {
			d := s.page(st)
			d.User, d.CSRF, d.Message, d.Class = v.User, v.CSRF, "That code was not accepted.", "err"
			render(w, http.StatusUnauthorized, "second", d)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case "/enrol":
		status, out := call(action+"enrol-totp", map[string]any{})
		d := s.page(st)
		d.User, d.CSRF = v.User, v.CSRF
		if status != http.StatusOK {
			d.Message, d.Class = "The enrolment could not be started.", "err"
			render(w, http.StatusBadGateway, "enrol", d)
			return
		}
		d.Secret, _ = out["secret"].(string)
		d.URI, _ = out["uri"].(string)
		render(w, http.StatusOK, "enrol", d)
	case "/confirm":
		status, out := call(action+"confirm-totp", map[string]any{"code": r.PostForm.Get("code")})
		d := s.page(st)
		d.User, d.CSRF = v.User, v.CSRF
		if status != http.StatusOK {
			d.Message, d.Class = "That code was not accepted. Start again if the app was set up wrongly.", "err"
			render(w, http.StatusUnauthorized, "enrol", d)
			return
		}
		if codes, ok := out["recovery-codes"].([]any); ok {
			for _, c := range codes {
				if cs, ok := c.(string); ok {
					d.Codes = append(d.Codes, cs)
				}
			}
			render(w, http.StatusOK, "codes", d)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// Redirect is the handler for the plain-HTTP listener (A-1532, A-1534). It never serves content. It
// answers an ACME http-01 challenge from the core, and otherwise redirects to HTTPS on the configured
// port, only to a host that passes the Host check, so the redirect cannot be aimed at another site.
func (s *Server) Redirect() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.st.Load()
		SecurityHeaders(w.Header(), "")
		if !st.S.HTTPRedirect {
			http.Error(w, "not available", http.StatusNotFound)
			return
		}
		const prefix = "/.well-known/acme-challenge/"
		challenge := strings.HasPrefix(r.URL.Path, prefix)
		// A certificate authority asks for the name or address it is validating, which the box may
		// not otherwise answer to (a WAN address, say), so a challenge is answered whatever the Host.
		// What it gets is the key authorization of a challenge that is open now, and nothing else.
		if !challenge && !st.Hosts.Allows(r.Host) {
			s.Counters.Host.Add(1)
			s.logRefused(st, r, "host")
			http.Error(w, "unknown name", http.StatusMisdirectedRequest)
			return
		}
		if !safeMethod(r.Method) {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if challenge {
			tok := strings.TrimPrefix(r.URL.Path, prefix)
			if tok == "" || strings.ContainsAny(tok, "/\\") {
				http.NotFound(w, r)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			if resp, ok := s.Core.ACME(ctx, tok); ok {
				w.Header().Set("Content-Type", "text/plain")
				io.WriteString(w, resp)
				return
			}
			http.NotFound(w, r)
			return
		}
		host := NormalizeHost(r.Host)
		if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
			// A link-local address keeps the client's zone, percent-encoded, or the browser could not follow
			// the redirect (A-5470). The Host check has already passed the address and the zone's shape.
			host = "[" + host + hostZone(r.Host) + "]"
		}
		if st.S.Port != 443 {
			host += ":" + strconv.Itoa(st.S.Port)
		}
		path := r.URL.EscapedPath()
		if path == "" || path[0] != '/' {
			path = "/"
		}
		target := "https://" + host + path
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}
