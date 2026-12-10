package api

import (
	"net/http"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// routeFunc answers a top-level route that is not an object's, for an identified actor. rest is the
// path after the route's root.
type routeFunc func(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string)

// publicFunc answers a route that needs no identity. It reports whether it answered; a request it
// declines goes on to the identified routes, as before.
type publicFunc func(s *Server, w http.ResponseWriter, r *http.Request, segs []string) bool

// extraRoutes and publicRoutes are filled by init() in the file that owns a route, keyed by the
// route's root, so a new route is a new file rather than an edit to serve. A root in either map is
// refused to an addon, and is reserved in the schema package so no object type can take it.
var (
	extraRoutes  = map[string]routeFunc{}
	publicRoutes = map[string]publicFunc{}
)

func init() {
	publicRoutes["schema"] = publicSchema
	publicRoutes["openapi.json"] = publicOpenAPI
}

// publicSchema answers the generated schema documents: /rest/schema and /rest/schema/<object>.
func publicSchema(s *Server, w http.ResponseWriter, r *http.Request, segs []string) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if len(segs) == 1 {
		writeRaw(w, s.schema)
		return true
	}
	if b, ok := s.objSchema["/"+strings.Join(segs[1:], "/")]; ok {
		writeRaw(w, b)
		return true
	}
	writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-PATH", Rule: "path", Path: r.URL.Path, Message: "no such object: /rest/schema lists them all"})
	return true
}

// publicOpenAPI answers /rest/openapi.json.
func publicOpenAPI(s *Server, w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) != 1 || r.Method != http.MethodGet {
		return false
	}
	writeRaw(w, s.openapi)
	return true
}
