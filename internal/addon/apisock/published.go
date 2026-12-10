package apisock

import (
	"encoding/json"
	"net/http"
)

// servePublished lists the ids of the rows the calling addon has published under a path (A-2490), so
// an addon that lost track of an entry, as when its own state file went, can find it and withdraw it.
// The owner is the addon's, from its socket, so it names no one else's rows; a path it has never
// published under is an empty list, not an error, so the answer doesn't tell it what other addons hold.
func (s *Server) servePublished(sk *sock, w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		http.Error(w, "published: ?path=<the object's path>", http.StatusBadRequest)
		return
	}
	ids, err := s.e.AddonPublished(sk.m.Owner(), path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ids": ids})
}
