package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

func init() { extraRoutes["job"] = onJob }

// onJob is /rest/job: the jobs the actor may see, one job, a held-open watch of it, its cancel and its
// removal (A-3475).
func onJob(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"jobs": s.e.Jobs(a)})
	case len(rest) == 1 && r.Method == http.MethodGet:
		j, err := s.e.GetJob(a, rest[0])
		if err != nil {
			s.writeJobErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": j})
	case len(rest) == 1 && r.Method == http.MethodDelete:
		if err := s.e.ForgetJob(a, rest[0]); err != nil {
			s.writeJobErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case len(rest) == 2 && rest[1] == "watch" && r.Method == http.MethodGet:
		s.watchJob(w, r, a, rest[0])
	case len(rest) == 2 && rest[1] == "cancel" && r.Method == http.MethodPost:
		j, err := s.e.CancelJob(a, rest[0])
		if err != nil {
			s.writeJobErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job": j})
	case len(rest) <= 2:
		methodNotAllowed(w, r)
	default:
		notFound(w, r)
	}
}

func (s *Server) writeJobErr(w http.ResponseWriter, err error) {
	if errors.Is(err, commit.ErrNoJob) {
		writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-JOB-2", Rule: "job", Message: err.Error()})
		return
	}
	s.writeErr(w, err)
}

// watchJob streams a job as it goes, one JSON object a line: {"progress": ...} when how far it is
// changes, {"text": ...} for each line it says, and {"job": ...} when it ends. The caller going ends the
// watch, not the job.
func (s *Server) watchJob(w http.ResponseWriter, r *http.Request, a commit.Actor, id string) {
	if _, err := s.e.GetJobQuiet(a, id); err != nil {
		s.writeJobErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	send := func(v any) {
		enc.Encode(v)
		if fl != nil {
			fl.Flush()
		}
	}
	var lastProgress commit.JobProgress
	sent, started := 0, false
	emit := func(j commit.Job) {
		if !started || j.Progress != lastProgress {
			if j.Progress != (commit.JobProgress{}) {
				send(map[string]any{"progress": j.Progress})
			}
			lastProgress = j.Progress
		}
		// The lines the job has said since the last, of the last it keeps.
		new := j.LinesTotal - sent
		if new > len(j.Lines) {
			new = len(j.Lines)
		}
		for _, l := range j.Lines[len(j.Lines)-new:] {
			send(map[string]any{"text": l})
		}
		sent = j.LinesTotal
		started = true
	}
	final, err := s.e.WatchJob(r.Context(), a, id, func(j commit.Job) bool { emit(j); return true })
	if err != nil {
		return
	}
	emit(final)
	send(map[string]any{"job": final})
}
