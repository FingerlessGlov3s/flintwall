package api

import (
	"net/http"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/schema"
)

func init() { extraRoutes["metrics"] = onMetrics }

// onMetrics is GET /rest/metrics/traffic?path=&name=&range=: one interface's traffic history from the on-box store
// (D-10, A-4321), as columns the web UI's graph draws. range is 1h, 24h, 7d or 30d; the last 5 minutes at one
// second are the interface's own rate-history in its status. The answer says where the history is kept and
// anything wrong with keeping it, so a graph never shows a gap without its reason.
func onMetrics(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if len(rest) != 1 || rest[0] != "traffic" {
		writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-METRICS-4", Rule: "metrics", Path: r.URL.Path,
			Message: "the history kept is /rest/metrics/traffic"})
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	q := r.URL.Query()
	rg, ok := metrics.RangeNamed(q.Get("range"))
	if !ok {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-METRICS-4", Rule: "metrics", Path: r.URL.Path, Field: "range",
			Message: "range must be 1h, 24h, 7d or 30d"})
		return
	}
	h := s.e.TrafficHistory()
	if h == nil {
		writeProblem(w, http.StatusServiceUnavailable, schema.Problem{Severity: schema.SevError, Code: "E-METRICS-5", Rule: "metrics", Path: r.URL.Path,
			Message: "this core keeps no traffic history"})
		return
	}
	link, err := s.e.TrafficLink(a, q.Get("path"), q.Get("name"))
	if err != nil {
		s.writeErr(w, err)
		return
	}
	cols := h.Query(link, rg)
	out := map[string]any{"name": link, "path": q.Get("path"), "range": rg.Name, "unit": "bit/s", "kept": h.Kept(), "columns": cols}
	if n := h.Note(); n != "" {
		out["note"] = n
	}
	if !cols.Known {
		out["note"] = joinNote(out["note"], "nothing has been recorded for "+link+" yet")
	}
	writeJSON(w, http.StatusOK, out)
}

func joinNote(old any, add string) string {
	if s, _ := old.(string); s != "" {
		return s + "; " + add
	}
	return add
}
