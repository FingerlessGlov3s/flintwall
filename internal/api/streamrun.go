package api

import (
	"context"
	"net/http"
	"regexp"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A watched run named by its caller (A-4911): a client that streams an action over plain HTTP, as the web
// interface does, has no relay to send Ctrl-C on, and closing its request ends the run with nothing more
// said. It names the run in HeaderRun instead, and POST /rest/stream/<name>/interrupt is that run's Ctrl-C:
// the run stops and sends what it has, its summary and its result, on the stream it is going on. Only the
// caller that started it can: the same user, session and token. A name is the caller's, never the box's,
// so a client knows it before the run has said anything.

// HeaderRun is the header a streamed action's caller names its run with.
const HeaderRun = "X-Flintwall-Run"

var runName = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

func init() { extraRoutes["stream"] = onStream }

// runKey is one caller's named run.
type runKey struct{ owner, name string }

// runOwner is who a run's interrupt must come from.
func runOwner(a commit.Actor) string { return a.User + "\x00" + a.Session + "\x00" + a.Token }

// nameRun registers a streamed run under its caller's name for it, and gives the function that forgets it.
// A name that is not one, or that this caller is using already, is refused before the run starts.
func (s *Server) nameRun(a commit.Actor, name string, stop context.CancelCauseFunc) (func(), *schema.Problem) {
	if !runName.MatchString(name) {
		return nil, &schema.Problem{Severity: schema.SevError, Code: "E-STREAM-3", Rule: "run-name", Message: "a run's name is 16 to 64 letters, digits, - or _"}
	}
	k := runKey{runOwner(a), name}
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	if s.runs == nil {
		s.runs = map[runKey]context.CancelCauseFunc{}
	}
	if _, ok := s.runs[k]; ok {
		return nil, &schema.Problem{Severity: schema.SevError, Code: "E-STREAM-3", Rule: "run-name", Message: "a run of this session already has that name"}
	}
	s.runs[k] = stop
	return func() {
		s.runsMu.Lock()
		delete(s.runs, k)
		s.runsMu.Unlock()
	}, nil
}

// onStream is /rest/stream/<name>/interrupt: Ctrl-C for the caller's own named run.
func onStream(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if len(rest) != 2 || rest[1] != "interrupt" {
		notFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r)
		return
	}
	s.runsMu.Lock()
	stop, ok := s.runs[runKey{runOwner(a), rest[0]}]
	s.runsMu.Unlock()
	if !ok {
		writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-STREAM-2", Rule: "run", Message: "no run of this session has that name: it has ended, or it was never started here"})
		return
	}
	stop(recon.ErrStopped)
	writeJSON(w, http.StatusOK, map[string]any{"interrupted": true})
}
