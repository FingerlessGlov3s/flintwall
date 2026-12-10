package api

import (
	"net/http"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// ServeAs answers one /rest/ request in the process, as an actor a caller has already identified: the
// way the web socket serves a bearer token's request, so every check, refusal, audit record and error
// code is the REST API's own. The MCP endpoint drives the API through it rather than keep a copy of any
// route (A-5603). A client's own session and channel headers are dropped, as the web socket drops them:
// the actor is the whole of who is asking.
func (s *Server) ServeAs(w http.ResponseWriter, r *http.Request, a commit.Actor) {
	r.Header.Del(HeaderSession)
	r.Header.Del(HeaderVia)
	s.serve(w, r.WithContext(contextWithWebActor(r.Context(), a)))
}

// Registry is the schema registry the server's routes are generated from.
func (s *Server) Registry() *schema.Registry { return s.reg }
