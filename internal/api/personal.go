package api

import (
	"net/http"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// onPersonal is a personal object's one row, the requesting user's own: read, or written at once
// with no candidate, as it isn't config.
func (s *Server) onPersonal(w http.ResponseWriter, r *http.Request, a commit.Actor, o *schema.Object) {
	var row schema.Row
	var err error
	switch r.Method {
	case http.MethodGet:
		row, err = s.e.Personal(a, o.Path)
	case http.MethodPatch:
		body, p := readObject(r)
		if p != nil {
			writeProblem(w, bodyStatus(p), *p)
			return
		}
		delete(body, "id")
		row, err = s.e.SetPersonal(a, o.Path, body)
	default:
		methodNotAllowed(w, r)
		return
	}
	if err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.encodeRow(o, row))
}
