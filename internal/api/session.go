package api

import (
	"net/http"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

func (s *Server) onSession(w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		// The caller's own facts, whatever kind of request it is (A-3467).
		writeJSON(w, http.StatusOK, s.e.SessionSelf(a))
	case len(rest) == 0 && r.Method == http.MethodPost:
		// A token is not a session: it can't take a person's session slots.
		if a.Token != "" {
			writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "an API token doesn't make sessions: each request stands alone"})
			return
		}
		// The CLI says how it came in. M2's simple client sends nothing, and keeps M2's rules.
		var opts commit.SessionOptions
		if !readStruct(w, r, &opts) {
			return
		}
		// What channel it came by is the connection's to say, or the login record's (A-806), not the
		// body's: a declared "ssh" would count against max-sessions (A-1112). The body's word is kept
		// only as the sign of a client that describes its session.
		opts.Declared = opts.Via != ""
		opts.Via = ""
		sess, err := s.e.NewSessionWith(a, opts)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, sess)
	case len(rest) == 1 && rest[0] == "second-factor" && r.Method == http.MethodPost:
		// The session's TOTP or recovery code (A-502), in a body, so it's never in a URL.
		var body struct {
			Code string `json:"code"`
		}
		if !readStruct(w, r, &body) {
			return
		}
		if a.Session == "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "send " + HeaderSession})
			return
		}
		if err := s.e.VerifySecondFactor(a, body.Code); err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"second-factor": "done"})
	case len(rest) == 1 && rest[0] == "watch" && r.Method == http.MethodGet:
		// Held open by the CLI for as long as it runs. It returns when the session is killed,
		// so the CLI can say so and exit, and when the CLI goes, the session goes with it,
		// and any shell it started.
		if a.Session == "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "send " + HeaderSession})
			return
		}
		done := s.e.SessionDone(a.Session)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{\"watching\":true}\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-done:
			w.Write([]byte("{\"ended\":true}\n"))
		case <-r.Context().Done():
			// A web session outlives its page: a reload or a dropped connection is not a logout.
			if a.Via != "web" {
				s.e.EndSession(a)
			}
		}
	case len(rest) == 0 && r.Method == http.MethodDelete:
		if a.Session == "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "send " + HeaderSession})
			return
		}
		if err := s.e.EndSession(a); err != nil {
			s.writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ended": a.Session})
	case len(rest) == 0 && r.Method == http.MethodPatch:
		// The session's own commit mode, staged or auto (D-05).
		var body struct {
			CommitMode string `json:"commit-mode"`
		}
		if !readStruct(w, r, &body) {
			return
		}
		if a.Session == "" {
			writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "session", Message: "send " + HeaderSession})
			return
		}
		if err := s.e.SetCommitMode(a, body.CommitMode); err != nil {
			s.writeErr(w, err)
			return
		}
		sess, _ := s.e.SessionInfo(a.Session)
		writeJSON(w, http.StatusOK, sess)
	case len(rest) == 1 && rest[0] == "attach" && r.Method == http.MethodGet:
		// Held open by the CLI. When the path dies the connection closes, and the
		// safe-mode grace period starts. That's the whole mechanism.
		release, err := s.e.Attach(a)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		defer release()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{\"attached\":true}\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	default:
		methodNotAllowed(w, r)
	}
}
