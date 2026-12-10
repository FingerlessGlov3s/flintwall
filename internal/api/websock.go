package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
)

// The core's web socket (A-1531, A-1560): the one place flintwall-web reaches the core. It checks
// who is on the other end by the kernel's word, so only the web process's uid gets anywhere, then
// takes what that process vouches for: a login to check, a session token to find, and the source
// address of a connection. A request on it carries no channel, session id or identity of a client's
// own: those headers are dropped and set again from the token.

type webActorKey struct{}

// Headers the web process sets. They are the web process's word, so the socket's peer check is what
// makes them mean anything.
const (
	HeaderWebToken  = "X-Flintwall-Web-Token"
	HeaderWebBearer = "X-Flintwall-Web-Bearer"
	HeaderWebSource = "X-Flintwall-Web-Source"
	HeaderWebLocal  = "X-Flintwall-Web-Local"
	HeaderCSRF      = "X-Flintwall-CSRF"
)

// WebOptions says how the web socket behaves.
type WebOptions struct {
	// UID is the web process's uid: any other peer is refused.
	UID int
	// PeerUID finds a connection's peer uid. The default asks the kernel.
	PeerUID func(*http.Request) (int, bool)
	// Challenge answers an ACME http-01 token.
	Challenge func(token string) (string, bool)
	// OnReport takes the web process's report (counters, the certificate in use).
	OnReport func(json.RawMessage)
	// Bearer finds the actor a bearer token stands for, for the API (A-1561). Nil refuses every token.
	Bearer func(token string, src netip.Addr, local string) (commit.Actor, bool)
	// MCP serves POST /mcp (and answers any other method itself) for the actor a bearer token stands
	// for. It is called only after the token has been checked, and the request body is already
	// limited. Nil means the path does not exist: 404 (A-5602).
	MCP func(w http.ResponseWriter, r *http.Request, a commit.Actor)
}

// WebHandler is the handler for the web socket.
func (s *Server) WebHandler(o WebOptions) http.Handler {
	if o.PeerUID == nil {
		o.PeerUID = func(r *http.Request) (int, bool) {
			c, _ := r.Context().Value(connKey{}).(net.Conn)
			return connOwner(c)
		}
	}
	h := &webHandler{s: s, o: o}
	return h
}

type webHandler struct {
	s *Server
	o WebOptions
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *webHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	uid, ok := h.o.PeerUID(r)
	if !ok || uid != h.o.UID {
		h.s.e.WebSocketRefused(uid, ok)
		jsonReply(w, http.StatusForbidden, map[string]string{"error": "not the web process"})
		return
	}
	// Nothing a client could have said about its own session or channel counts here.
	r.Header.Del(HeaderSession)
	r.Header.Del(HeaderVia)
	switch {
	case r.URL.Path == "/web/login" && r.Method == http.MethodPost:
		h.login(w, r)
	case r.URL.Path == "/web/logout" && r.Method == http.MethodPost:
		h.s.e.WebLogout(r.Header.Get(HeaderWebToken))
		jsonReply(w, http.StatusOK, map[string]bool{"ended": true})
	case r.URL.Path == "/web/session" && r.Method == http.MethodGet:
		v, ok := h.s.e.WebSessionByToken(r.Header.Get(HeaderWebToken))
		if !ok {
			jsonReply(w, http.StatusUnauthorized, map[string]string{"error": "no session"})
			return
		}
		jsonReply(w, http.StatusOK, v)
	case r.URL.Path == "/web/report" && r.Method == http.MethodPost:
		data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err == nil && h.o.OnReport != nil {
			h.o.OnReport(data)
		}
		jsonReply(w, http.StatusOK, map[string]bool{"ok": err == nil})
	case strings.HasPrefix(r.URL.Path, "/web/acme/") && r.Method == http.MethodGet:
		if h.o.Challenge != nil {
			if resp, ok := h.o.Challenge(strings.TrimPrefix(r.URL.Path, "/web/acme/")); ok {
				jsonReply(w, http.StatusOK, map[string]string{"response": resp})
				return
			}
		}
		jsonReply(w, http.StatusNotFound, map[string]string{"error": "no such challenge"})
	case strings.HasPrefix(r.URL.Path, "/rest/"):
		h.rest(w, r)
	case r.URL.Path == "/mcp":
		// Every method comes here, so the handler can answer a wrong one itself.
		h.mcp(w, r)
	default:
		jsonReply(w, http.StatusNotFound, map[string]string{"error": "no such route"})
	}
}

func (h *webHandler) login(w http.ResponseWriter, r *http.Request) {
	var req commit.WebLoginRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	res, err := h.s.e.WebLogin(req)
	switch {
	case err == nil:
		jsonReply(w, http.StatusOK, res)
	case errors.Is(err, commit.ErrWebBusy):
		jsonReply(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
	case errors.Is(err, commit.ErrWebFull):
		jsonReply(w, http.StatusConflict, map[string]string{"error": "full"})
	default:
		jsonReply(w, http.StatusUnauthorized, map[string]string{"error": "login failed"})
	}
}

// rest runs one /rest/ request as the session a token stands for, or the bearer token's actor.
func (h *webHandler) rest(w http.ResponseWriter, r *http.Request) {
	unauthorised := func() {
		writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-AUTH", Rule: "identity", Message: refusedMessage})
	}
	var a commit.Actor
	switch {
	case r.Header.Get(HeaderWebBearer) != "":
		act, ok := h.bearerActor(r)
		if !ok {
			unauthorised()
			return
		}
		if !h.tokenRate(w, act) {
			return
		}
		a = act
	default:
		v, ok := h.s.e.WebSessionByToken(r.Header.Get(HeaderWebToken))
		if !ok {
			unauthorised()
			return
		}
		if !safeHTTPMethod(r.Method) && !commit.WebCSRFOK(v, r.Header.Get(HeaderCSRF)) {
			writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-CSRF", Rule: "csrf", Message: "the CSRF token is missing or wrong"})
			return
		}
		// A web session is made by a login on this socket and by nothing else.
		if r.Method == http.MethodPost && strings.TrimSuffix(r.URL.Path, "/") == "/rest/session" {
			writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "a web session is made by logging in"})
			return
		}
		// The address of this request, which the web process vouches for, not the one the session logged
		// in from (A-3490). It is held to the user's allowed-address and the web service's allowed-from.
		src := v.Source
		if _, err := login.ParseSource(r.Header.Get(HeaderWebSource)); err == nil {
			src = login.SourceText(r.Header.Get(HeaderWebSource))
		}
		if err := h.s.e.WebRequestSource(v.ID, src); err != nil {
			h.s.writeErr(w, err)
			return
		}
		a = h.s.e.ActorForSession(v.User)
		a.Via, a.Source = "web", src
		r.Header.Set(HeaderSession, v.ID)
	}
	ctx := r.Context()
	r = r.WithContext(contextWithWebActor(ctx, a))
	h.s.serve(w, r)
}

// bearerActor is the actor a proxied bearer token stands for, with Via api and the source the web
// process vouches for. REST and MCP both authenticate through it, so the token checks, the allowed
// sources and the failure lockout are the same for both.
func (h *webHandler) bearerActor(r *http.Request) (commit.Actor, bool) {
	src, err := netip.ParseAddr(r.Header.Get(HeaderWebSource))
	if err != nil || h.o.Bearer == nil {
		return commit.Actor{}, false
	}
	a, ok := h.o.Bearer(r.Header.Get(HeaderWebBearer), src.Unmap(), r.Header.Get(HeaderWebLocal))
	if !ok {
		return commit.Actor{}, false
	}
	a.Via = "api"
	a.Source = login.SourceString(src)
	return a, true
}

// mcp runs one /mcp request as the actor its bearer token stands for, and hands it to the MCP
// handler. With no handler plugged in the path does not exist (A-5602). Only a bearer token is a
// credential here: no session cookie reaches this far, and none would be used.
func (h *webHandler) mcp(w http.ResponseWriter, r *http.Request) {
	if h.o.MCP == nil {
		jsonReply(w, http.StatusNotFound, map[string]string{"error": "no such route"})
		return
	}
	if r.Header.Get(HeaderWebBearer) == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-AUTH", Rule: "identity", Message: "send a bearer token"})
		return
	}
	a, ok := h.bearerActor(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-AUTH", Rule: "identity", Message: refusedMessage})
		return
	}
	if !h.tokenRate(w, a) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	h.o.MCP(w, r, a)
}

// tokenRate holds a token's request to the API's per-token request rate, REST and MCP counted together
// (A-5711): once per request that reaches the core, after the token has been authenticated, so a bad token
// never spends a good one's requests and a refusal here is no failed login. Over it, the answer is 429 with
// the seconds to wait.
func (h *webHandler) tokenRate(w http.ResponseWriter, a commit.Actor) bool {
	wait, err := h.s.e.TokenRequest(a)
	if err == nil {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(wait.Seconds()))))
	h.s.writeErr(w, err)
	return false
}

func safeHTTPMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func contextWithWebActor(ctx context.Context, a commit.Actor) context.Context {
	return context.WithValue(ctx, webActorKey{}, a)
}
