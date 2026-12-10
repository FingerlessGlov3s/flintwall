// Package api is the REST API. Routes for object types are generated from the schema
// registry, not written by hand, so every object has them by construction (R-41,
// R-42), and a request goes through one code path whichever client sent it.
//
// Nothing here makes decisions about config. It parses, asks the engine, and answers.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// Headers.
const (
	HeaderCandidate = "X-Flintwall-Candidate"
	HeaderSession   = "X-Flintwall-Session"
	HeaderVia       = "X-Flintwall-Via"
	// HeaderBackground marks a request the user did not make, which does not reset the idle timer.
	HeaderBackground = "X-Flintwall-Background"
)

const maxBody = 16 << 20

// Server serves the API.
type Server struct {
	e        *commit.Engine
	reg      *schema.Registry
	identify func(*http.Request) (commit.Actor, error)
	log      *slog.Logger
	openapi  []byte
	schema   []byte
	// objSchema is each object's own part of the schema, by path, so a client can ask for one.
	objSchema map[string][]byte
	// runs are the streamed runs their callers named, for each one's own interrupt (A-4911).
	runsMu sync.Mutex
	runs   map[runKey]context.CancelCauseFunc
}

// New builds a server. identify decides who a request is from. On the real socket
// that's the peer's credentials, and it's the one seam tests replace.
func New(e *commit.Engine, identify func(*http.Request) (commit.Actor, error), log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{e: e, reg: e.Registry(), identify: identify, log: log}
	var err error
	if s.openapi, err = schema.Encode(BuildOpenAPIFor(s.reg, e.Build())); err != nil {
		return nil, err
	}
	if s.schema, err = schema.Encode(map[string]any{"schema-version": schema.Version, "objects": s.reg.Meta()}); err != nil {
		return nil, err
	}
	s.objSchema = map[string][]byte{}
	for _, m := range s.reg.Meta() {
		if s.objSchema[m.Path], err = schema.Encode(map[string]any{"schema-version": schema.Version, "object": m}); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type connKey struct{}

// Serve runs the API on a listener until ctx ends, with the limits in limits.go. There is deliberately no write
// timeout: a session attach is a connection held open for as long as it's alive. The
// listener is a local socket, so nothing slow can arrive from outside.
func Serve(ctx context.Context, l net.Listener, h http.Handler) error {
	return serveWith(ctx, l, h, defaultLimits())
}

// ServeWeb is Serve for the web socket. Every request of every web user comes from the one web process, so
// the caps are those of a network service's front, not a local client's: a connection per concurrent
// request, many users, and each refused login holding one for seconds. The web process bounds
// what one source can have in progress.
func ServeWeb(ctx context.Context, l net.Listener, h http.Handler) error {
	lim := defaultLimits()
	lim.perUser, lim.total = webMaxConnsPerUser, webMaxConns
	return serveWith(ctx, l, h, lim)
}

// The web socket's caps: the web process may hold as many connections as its own limit lets in, plus the
// held-open watches of up to 1,000 sessions.
const (
	webMaxConnsPerUser = 4096
	webMaxConns        = 4608
)

func serveWith(ctx context.Context, l net.Listener, h http.Handler, lim limits) error {
	l = newLimitListener(l, lim)
	srv := &http.Server{
		Handler:           withBodyDeadline(h, lim.body),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       lim.idle,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if lc, ok := c.(*limitConn); ok {
				c = lc.Conn // the peer check wants the socket itself
			}
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			srv.Close()
		}
	}()
	err := srv.Serve(l)
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// splitPath splits on the escaped form, so a selector can hold a slash: a route's key
// can be 2001:db8::/32, and it's sent as 2001:db8::%2F32.
func splitPath(r *http.Request) ([]string, bool) {
	raw := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	raw = strings.TrimSuffix(raw, "/")
	parts := strings.Split(raw, "/")
	for i, p := range parts {
		u, err := url.PathUnescape(p)
		if err != nil {
			return nil, false
		}
		parts[i] = u
	}
	return parts, true
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	segs, ok := splitPath(r)
	if !ok || len(segs) == 0 || segs[0] != "rest" {
		writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: r.URL.Path, Message: "no such path"})
		return
	}
	segs = segs[1:]
	if len(segs) == 0 {
		writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: r.URL.Path, Message: "no such path"})
		return
	}
	// A request that came through the web socket was identified there, by the web process's word and
	// the session's token; every other request is identified by its local peer.
	var a commit.Actor
	var err error
	wa, viaWeb := r.Context().Value(webActorKey{}).(commit.Actor)
	// Generated documents need no identity on the local socket, where its mode bits already decide who
	// gets this far. Through the web socket they are answered after the checks below.
	if h, ok := publicRoutes[segs[0]]; ok && !viaWeb && h(s, w, r, segs) {
		return
	}
	if viaWeb {
		a = wa
	} else {
		a, err = s.identify(r)
	}
	if err != nil {
		msg := "can't tell who this request is from"
		if errors.Is(err, commit.ErrTokenRefused) {
			// Every token refusal, whatever the reason, answers with the one sentence a refused web request does:
			// the reason is for the audit log, and a client is not told which check it failed (MCP-11).
			msg = refusedMessage
		}
		writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-AUTH", Rule: "identity", Message: msg})
		return
	}
	peer := a.Peer
	if a.Peer {
		// Who the kernel says connected, with the permissions the running config gives them, and
		// the process, whose login decides a second factor (A-806).
		pid := a.PID
		a = s.e.ActorFor(a.User, a.UID)
		a.PID = pid
		if a.Refused != "" {
			// Neither root nor a Flintwall user, or not the account of the user it names (A-1547).
			s.e.AuditPeerRefused(a)
			writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-AUTH", Rule: "identity",
				Message: "this local account is not a Flintwall user, so it is not served: " + a.Refused})
			return
		}
	}
	if v := r.Header.Get(HeaderVia); v == "cli" {
		a.Via = "cli"
	}
	if id := r.Header.Get(HeaderSession); id != "" {
		if !s.e.SessionValid(a.User, id) {
			writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "no such session for this user"})
			return
		}
		// A web session is only used through the web socket: its id on the local socket is not a way in.
		if info, ok := s.e.SessionInfo(id); ok && info.Via == "web" && r.Context().Value(webActorKey{}) == nil {
			writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "no such session for this user"})
			return
		}
		// A terminal's session is the CLI the core started in it, and is accepted on the local socket from
		// that process alone, and never through the web socket (A-3489).
		if info, ok := s.e.SessionInfo(id); ok && info.Via == "terminal" && (viaWeb || !peer || !s.e.TerminalPeerOK(id, a.PID)) {
			writeProblem(w, http.StatusUnauthorized, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "no such session for this user"})
			return
		}
		a.Session = id
		if info, ok := s.e.SessionInfo(id); ok {
			reqSource := a.Source
			a.Via, a.Source, a.Local, a.Auth = info.Via, info.Source, info.Local, info.Auth
			if viaWeb && reqSource != "" {
				// A web request is audited with the address it came from, not the session's last (A-3490).
				a.Source = reqSource
			}
			// A request the web UI marks as background, such as a poll, is not the user being active.
			// Nor is opening an event socket or a terminal: a browser cannot mark a WebSocket request, and a page
			// that reconnects its socket after each drop would otherwise never be idle (A-3977).
			if r.Header.Get(HeaderBackground) != "1" && !socketOpen(segs, r) {
				s.e.Touch(id)
			}
		}
	}
	// A password login of a user with TOTP gives its code before anything else (A-502), and such a
	// user's requests come in a session, or a request with none would never be asked.
	if sf := s.e.SecondFactor(a.Session); a.Session != "" && sf != "" && !secondFactorAllowed(segs, r.Method, sf) {
		// 403, not 401: the session is known and live, and 401 is the web process's cue to clear the
		// cookie, which would log a user out for asking early.
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-SECOND-FACTOR", Rule: "second-factor",
			Message: secondFactorMessage(sf)})
		return
	}
	if a.Session != "" && s.e.MustChangePassword(a.Session) && !changePasswordAllowed(segs, r.Method) {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-USER-6", Rule: "must-change-password", Message: "this password has expired: set a new one first (set-password on your own user), and nothing else works until you have"})
		return
	}
	if peer && a.Session == "" && !(segs[0] == "session" && len(segs) == 1 && r.Method == http.MethodPost) && s.e.UserNeedsSession(a.User) {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-SECOND-FACTOR", Rule: "second-factor",
			Message: "this user has a second factor or an expired password, so requests come in a session that has dealt with it"})
		return
	}
	if h, ok := publicRoutes[segs[0]]; ok && viaWeb && h(s, w, r, segs) {
		return
	}
	if r.Method == http.MethodGet && !a.Can(commit.PermRead) {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "permission", Path: r.URL.Path, Message: "this user can't read"})
		return
	}
	if a.Owner != "" && !s.addonRoute(segs) {
		// An addon's reach is its approval: the objects its read scopes cover, and its managed
		// state. The routes that span the whole box, export, history, audit, status and the
		// commit pipeline's, aren't in it (A-794).
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "permission", Path: r.URL.Path,
			Message: "an addon reaches only objects within its read scopes, and its managed state"})
		return
	}
	switch segs[0] {
	case "status":
		s.onStatus(w, r, a, segs[1:])
	case "alarm":
		s.onAlarm(w, r, a, segs[1:])
	case "session":
		s.onSession(w, r, a, segs[1:])
	case "candidate":
		s.onCandidate(w, r, a, segs[1:])
	case "diff":
		s.onDiff(w, r, a, segs[1:])
	case "discard":
		s.onDiscard(w, r, a, segs[1:])
	case "commit":
		s.onCommit(w, r, a, segs[1:])
	case "validate":
		s.onValidate(w, r, a, segs[1:])
	case "rollback":
		s.onRollback(w, r, a, segs[1:])
	case "history":
		s.onHistory(w, r, a, segs[1:])
	case "safe-mode":
		s.onSafeMode(w, r, a, segs[1:])
	case "export":
		s.onExport(w, r, a, segs[1:])
	case "import":
		s.onImport(w, r, a, segs[1:])
	case "audit":
		s.onAudit(w, r, a, segs[1:])
	case "managed":
		s.onManaged(w, r, a, segs[1:])
	default:
		if h, ok := extraRoutes[segs[0]]; ok {
			h(s, w, r, a, segs[1:])
			return
		}
		if len(segs) == 3 && segs[0] == "system" && segs[1] == "shell" && segs[2] == "open" {
			s.onShellOpen(w, r, a)
			return
		}
		s.onObject(w, r, a, segs)
	}
}

// addonRoute reports whether an addon's actor may use a route at all: managed, or an object's,
// which then holds it to its read scopes. Anything else, including a top-level route added later,
// is refused (A-794).
func (s *Server) addonRoute(segs []string) bool {
	if segs[0] == "managed" {
		return true
	}
	if len(segs) == 3 && segs[0] == "system" && segs[1] == "shell" && segs[2] == "open" {
		return false
	}
	if _, ok := extraRoutes[segs[0]]; ok {
		return false
	}
	if _, ok := publicRoutes[segs[0]]; ok {
		return false
	}
	switch segs[0] {
	case "status", "alarm", "session", "candidate", "diff", "discard", "commit", "validate", "rollback", "history", "safe-mode", "export", "import", "audit":
		return false
	}
	o, _ := s.reg.Match(segs)
	// A personal object is a person's own.
	return o != nil && !o.Personal
}

// secondFactorAllowed is what a session waiting for its second factor may do: give it, end the
// session or be watched ending, and, for one that must enrol, its own enrolment, which the engine
// holds to the session's own row.
func secondFactorAllowed(segs []string, method, sf string) bool {
	switch {
	case len(segs) == 2 && segs[0] == "session" && segs[1] == "second-factor" && method == http.MethodPost,
		len(segs) == 1 && segs[0] == "session" && (method == http.MethodDelete || method == http.MethodGet),
		len(segs) == 2 && segs[0] == "session" && segs[1] == "watch" && method == http.MethodGet:
		return true
	}
	n := len(segs)
	return sf == commit.SecondFactorEnrol && method == http.MethodPost && n == 5 && segs[0] == "system" && segs[1] == "user" &&
		segs[3] == "action" && (segs[4] == "enrol-totp" || segs[4] == "confirm-totp")
}

// changePasswordAllowed is what a session held to a password change may do: set the password of its own
// row (the engine checks it is its own), end itself, and watch.
func changePasswordAllowed(segs []string, method string) bool {
	switch {
	case len(segs) == 1 && segs[0] == "session" && (method == http.MethodDelete || method == http.MethodGet),
		len(segs) == 2 && segs[0] == "session" && segs[1] == "watch" && method == http.MethodGet:
		return true
	}
	return method == http.MethodPost && len(segs) == 5 && segs[0] == "system" && segs[1] == "user" && segs[3] == "action" && segs[4] == "set-password"
}

func secondFactorMessage(sf string) string {
	if sf == commit.SecondFactorEnrol {
		return "this account must enrol TOTP before anything else: enrol-totp, then confirm-totp with a code from the app"
	}
	return "this session needs its verification code first"
}

func writeRaw(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := schema.Encode(v)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, schema.Problem{Severity: schema.SevError, Code: "E-INTERNAL", Rule: "encode", Message: "response can't be encoded"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(data)
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, http.StatusMethodNotAllowed, schema.Problem{Severity: schema.SevError, Code: "E-METHOD", Rule: "method", Path: r.URL.Path, Message: r.Method + " isn't supported here"})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: r.URL.Path, Message: "no such path"})
}

func candidateOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.Header.Get(HeaderCandidate)
	if id == "" {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-CANDIDATE", Rule: "candidate-required", Path: r.URL.Path,
			Message: "this needs a candidate: send " + HeaderCandidate + ". Changes are always staged"})
		return "", false
	}
	return id, true
}

func (s *Server) onStatus(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	writeJSON(w, http.StatusOK, s.e.StatusFor(a))
}

func (s *Server) onAlarm(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alarms": s.e.AlarmsFor(a), "counts": s.e.AlarmCountsFor(a)})
}

func (s *Server) onCandidate(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"candidates": s.e.Candidates(a)})
	case len(rest) == 0 && r.Method == http.MethodPost:
		if !readStruct(w, r, &struct{}{}) {
			return
		}
		info, err := s.e.NewCandidate(a)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, info)
	case len(rest) == 1 && r.Method == http.MethodGet:
		info, err := s.e.CandidateInfoOf(a, rest[0])
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, info)
	case len(rest) == 1 && r.Method == http.MethodDelete:
		if err := s.e.Discard(a, rest[0]); err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"discarded": rest[0]})
	case len(rest) == 2 && (rest[1] == "undo" || rest[1] == "redo") && r.Method == http.MethodPost:
		if !readStruct(w, r, &struct{}{}) {
			return
		}
		info, err := s.e.Undo(a, rest[0], rest[1] == "redo")
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, info)
	case len(rest) == 2 && rest[1] == "rebase" && r.Method == http.MethodPost:
		var body struct {
			Resolve string `json:"resolve"`
		}
		if !readStruct(w, r, &body) {
			return
		}
		info, err := s.e.Rebase(a, rest[0], body.Resolve)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, info)
	default:
		methodNotAllowed(w, r)
	}
}

func (s *Server) onDiff(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	if from := r.URL.Query().Get("from"); from != "" {
		// Against any revision: the candidate if one is named, otherwise running.
		rev, err := strconv.Atoi(from)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-REV", Rule: "revision", Message: "from= must be a revision number"})
			return
		}
		d, err := s.e.DiffFrom(a, r.Header.Get(HeaderCandidate), rev)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, d)
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	d, err := s.e.Diff(a, id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) onDiscard(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodPost || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	var body struct {
		Path     string `json:"path"`
		Selector string `json:"selector"`
	}
	if !readStruct(w, r, &body) {
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	if body.Path != "" {
		// Only the changes under a path, or to one row.
		info, err := s.e.DiscardUnder(a, id, body.Path, body.Selector)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"candidate": info})
		return
	}
	if err := s.e.Discard(a, id); err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"discarded": id})
}

// reportStatus picks a status code, so a client that checks only that still can't
// mistake a failed commit for a good one.
func reportStatus(rep *commit.Report) int {
	switch rep.Status {
	case commit.StatusApplied, commit.StatusOK, commit.StatusNoChange:
		return http.StatusOK
	case commit.StatusRefused:
		for _, p := range rep.Problems {
			switch p.Code {
			case "E-PERM":
				return http.StatusForbidden
			case "E-CANDIDATE":
				return http.StatusNotFound
			}
		}
		return http.StatusConflict
	case commit.StatusNeedsAck:
		return http.StatusConflict
	case commit.StatusRejected:
		return http.StatusUnprocessableEntity
	}
	return http.StatusInternalServerError
}

func (s *Server) onCommit(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r)
		return
	}
	if len(rest) == 1 && rest[0] == "confirm" {
		if !readStruct(w, r, &struct{}{}) {
			return
		}
		if err := s.e.Confirm(r.Context(), a); err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"confirmed": true})
		return
	}
	if len(rest) != 0 {
		notFound(w, r)
		return
	}
	var body struct {
		Message     string   `json:"message"`
		Acknowledge []string `json:"acknowledge"`
		Confirm     string   `json:"confirm"`
		DryRun      bool     `json:"dry-run"`
		// MaxImpact holds the plan to a class, refusing a commit above it (A-4420).
		MaxImpact string `json:"max-impact"`
		// ExpectDigest and ExpectRevision are the candidate's digest and the running revision the client
		// looked at, compared by the engine under its locks (A-5720).
		ExpectDigest   string `json:"expect-digest"`
		ExpectRevision *int   `json:"expect-revision"`
		// CurrentPassword is for a web session that changes its own user's SSH keys (A-2921).
		CurrentPassword string `json:"current-password"`
	}
	if !readStruct(w, r, &body) {
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	req := commit.Request{Actor: a, Candidate: id, Message: body.Message, Acknowledge: body.Acknowledge, DryRun: body.DryRun, CurrentPassword: body.CurrentPassword,
		ExpectDigest: body.ExpectDigest, ExpectRevision: body.ExpectRevision}
	if body.MaxImpact != "" {
		var im schema.Impact
		if err := im.UnmarshalText([]byte(body.MaxImpact)); err != nil {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Field: "max-impact", Path: "/commit", Message: "must be one of live, peer, flap, restart, recreate"})
			return
		}
		req.MaxImpact = &im
	}
	if body.Confirm != "" {
		d, err := schema.ParseDuration(body.Confirm)
		if err != nil || d <= 0 {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Field: "confirm", Path: "/commit", Message: "must be a duration such as 30s or 5m"})
			return
		}
		req.Confirm = d
	}
	rep, err := s.e.Commit(r.Context(), req)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, reportStatus(rep), rep)
}

// onValidate is a commit that stops before it applies, with no body to send: the same report a commit
// would give, so a client that stages learns its candidate is whole before it asks to apply it (staging
// itself checks one field at a time, and a missing field or a rule between fields shows only here).
func (s *Server) onValidate(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	rep, err := s.e.Commit(r.Context(), commit.Request{Actor: a, Candidate: id, DryRun: true})
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, reportStatus(rep), rep)
}

func (s *Server) onRollback(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodPost || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	var body struct {
		To          *int     `json:"to"`
		Session     string   `json:"session"`
		Message     string   `json:"message"`
		Acknowledge []string `json:"acknowledge"`
		DryRun      bool     `json:"dry-run"`
		// ExpectRevision is the running revision the client looked at, compared under the commit lock (A-5720).
		ExpectRevision *int `json:"expect-revision"`
	}
	if !readStruct(w, r, &body) {
		return
	}
	if (body.To == nil) == (body.Session == "") {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-REQUIRED", Rule: "required", Path: "/rollback", Field: "to",
			Message: "give one of to, a revision, or session, whose commits are all undone"})
		return
	}
	// The same request Rollback and RollbackSession make, with what the client looked at.
	req := commit.Request{Actor: a, RollbackTo: body.To, RollbackSession: body.Session, Message: body.Message, Acknowledge: body.Acknowledge,
		DryRun: body.DryRun, ExpectRevision: body.ExpectRevision}
	rep, err := s.e.Commit(r.Context(), req)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, reportStatus(rep), rep)
}

func (s *Server) onSafeMode(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	// A terminal ends with its window, so it must not hold the box's guard: the web UI's own switch is the
	// one (A-3489).
	if a.Via == "terminal" && r.Method != http.MethodGet {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-TERM-2", Rule: "terminal", Path: r.URL.Path,
			Message: "safe mode is the web UI's own switch: it can't be used from a terminal"})
		return
	}
	if len(rest) == 1 && rest[0] == "heartbeat" && r.Method == http.MethodPost {
		if !readStruct(w, r, &struct{}{}) {
			return
		}
		if err := s.e.Heartbeat(a); err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if len(rest) != 0 {
		notFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"safe-mode": s.e.SafeModeStatus(), "confirm": s.e.ConfirmStatusNow()})
	case http.MethodPost:
		var body struct {
			Action  string `json:"action"`
			Timeout string `json:"timeout"`
		}
		if !readStruct(w, r, &body) {
			return
		}
		switch body.Action {
		case "on":
			var opts commit.SafeModeOptions
			if body.Timeout != "" {
				d, err := schema.ParseDuration(body.Timeout)
				if err != nil || d <= 0 {
					writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/safe-mode", Field: "timeout", Message: "must be a duration such as 5m"})
					return
				}
				opts.Timeout = d
			}
			st, err := s.e.SafeModeOn(r.Context(), a, opts)
			if err != nil {
				s.writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, st)
		case "off":
			if err := s.e.SafeModeOff(r.Context(), a); err != nil {
				s.writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"safe-mode": nil})
		case "discard":
			rep, err := s.e.SafeModeDiscard(r.Context(), a)
			if err != nil {
				s.writeErr(w, err)
				return
			}
			writeJSON(w, reportStatus(rep), rep)
		case "takeover":
			st, err := s.e.SafeModeTakeover(r.Context(), a)
			if err != nil {
				s.writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, st)
		default:
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/safe-mode", Field: "action", Message: "must be one of on, off, discard, takeover"})
		}
	default:
		methodNotAllowed(w, r)
	}
}

func (s *Server) onExport(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if len(rest) != 0 {
		notFound(w, r)
		return
	}
	var passphrase, format string
	switch r.Method {
	case http.MethodGet:
		format = r.URL.Query().Get("format")
	case http.MethodPost:
		// POST, so a passphrase is never in a URL, where it could end up in a log.
		var body struct {
			Format     string `json:"format"`
			Passphrase string `json:"passphrase"`
		}
		if !readStruct(w, r, &body) {
			return
		}
		format, passphrase = body.Format, body.Passphrase
	default:
		methodNotAllowed(w, r)
		return
	}
	switch format {
	case "", "cli":
		if passphrase != "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/export", Field: "passphrase", Message: "the CLI format never carries secrets: use format=json"})
			return
		}
		q := r.URL.Query()
		opts := commit.TextExportOptions{Path: q.Get("path"), Verbose: q.Get("verbose") == "yes", Candidate: q.Get("candidate"), ShowSecrets: q.Get("show-secrets") == "yes"}
		if opts.Path != "" && s.reg.Object(opts.Path) == nil && !s.anyUnder(opts.Path) {
			writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: opts.Path, Message: "no such path"})
			return
		}
		text, err := s.e.ExportTextWith(a, opts)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, text)
	case "json":
		if r.URL.Query().Get("show-secrets") != "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/export", Field: "show-secrets", Message: "only the CLI format takes show-secrets: the JSON form carries secrets under a passphrase"})
			return
		}
		data, err := s.e.Export(a, passphrase)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeRaw(w, data)
	default:
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/export", Field: "format", Message: "must be json or cli"})
	}
}

func (s *Server) onImport(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodPost || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	var body struct {
		Doc              json.RawMessage `json:"doc"`
		Text             *string         `json:"text"`
		Mode             string          `json:"mode"`
		Passphrase       string          `json:"passphrase"`
		KeepNodeSpecific bool            `json:"keep-node-specific"`
	}
	if !readStruct(w, r, &body) {
		return
	}
	id, ok := candidateOf(w, r)
	if !ok {
		return
	}
	if body.Text != nil {
		// A text export, read declaratively (A-127).
		if body.Mode != "" && body.Mode != "merge" && body.Mode != "replace" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: "/import", Field: "mode", Message: "must be replace or merge"})
			return
		}
		res, err := s.e.ImportText(a, id, *body.Text, commit.TextImportOptions{Merge: body.Mode == "merge"})
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	res, err := s.e.Import(a, id, body.Doc, commit.ImportOptions{Passphrase: body.Passphrase, KeepNodeSpecific: body.KeepNodeSpecific})
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) onManaged(w http.ResponseWriter, r *http.Request, a commit.Actor, segs []string) {
	o, rest := s.reg.Match(segs)
	if o == nil {
		notFound(w, r)
		return
	}
	var body map[string]any
	if r.Method != http.MethodDelete {
		var p *schema.Problem
		if body, p = readObject(r); p != nil {
			writeProblem(w, http.StatusBadRequest, *p)
			return
		}
	}
	var res *commit.ManagedResult
	var err error
	switch {
	case r.Method == http.MethodPatch && (len(rest) == 1 || (o.Kind == schema.Singleton && len(rest) == 0)):
		sel := ""
		if len(rest) == 1 {
			sel = rest[0]
		}
		var ifRev *int64
		if v := r.URL.Query().Get("if-revision"); v != "" {
			n, perr := strconv.ParseInt(v, 10, 64)
			if perr != nil {
				writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-REVISION", Rule: "if-revision", Message: "if-revision must be a number"})
				return
			}
			ifRev = &n
		}
		res, err = s.e.ManagedWriteIf(r.Context(), a, o.Path, sel, body, ifRev)
	case r.Method == http.MethodPost && len(rest) == 0:
		res, err = s.e.ManagedPublish(r.Context(), a, o.Path, body)
	case r.Method == http.MethodDelete && len(rest) == 1:
		res, err = s.e.ManagedRemove(r.Context(), a, o.Path, rest[0])
	default:
		methodNotAllowed(w, r)
		return
	}
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// socketOpen says a request is the opening of one of the interface's WebSockets, which the page makes by
// itself and not the user.
func socketOpen(segs []string, r *http.Request) bool {
	return r.Method == http.MethodGet && len(segs) == 1 && (segs[0] == "events" || segs[0] == "terminal") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}
