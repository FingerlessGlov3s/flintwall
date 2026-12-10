// Package fake serves the addon API in memory, so an addon's tests run with no box: claims,
// publishing with scopes, revisions, the write rate, refusals, ready, status and log. It answers
// as the box does, with the same status codes, so an addon's handling of a refusal is tested too.
package fake

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Server is the fake box.
type Server struct {
	mu sync.Mutex
	// Rows are what reads return, by path: the operator's config as the addon may see it.
	Rows map[string][]map[string]any
	// Singletons are singleton objects' rows, by path, read as the box answers one: the row itself,
	// not a list (A-784).
	Singletons map[string]map[string]any
	// Readable are the path prefixes reads are allowed under. Empty allows every path in Rows.
	Readable []string
	// Claims are the fields the addon may set, by "path/row".
	Claims map[string][]string
	// PublishAt are the paths it may publish at, each with the scope field=value its rows must
	// carry, or "" for none.
	PublishAt map[string]string
	// Writes allowed before 429, for testing an addon's handling of its write-rate. 0 is no limit.
	Burst int
	// Refuse makes the next write fail with this status, once.
	Refuse int
	// Secrets are the addon's own secrets, by "path/row/field".
	Secrets map[string]string
	// StatusOf is what a row's status read returns, by "path/selector".
	StatusOf map[string]map[string]any
	// Kernel is what a ?view=kernel read returns, by path.
	Kernel map[string][]map[string]any

	// What the addon did.
	Values    map[string]map[string]any // by "path/row"
	Revisions map[string]int64
	Published map[string]map[string]any // by "path/id"
	Ready     int
	Statuses  []string
	Failed    bool
	Logs      []string
	// RowStatus is what the addon reported of its own rows, by "path/id".
	RowStatus map[string]map[string]any
	// Notified is each webhook the addon asked for, in order, as the request's body.
	Notified []map[string]any
	// PortsGranted are the services the addon may set-ports on, as the box grants them from its
	// config rows. Ports is what it set on each, nil until it does.
	PortsGranted []string
	Ports        map[string][]string
	writes       int

	// The event connection (events.go).
	evMu   sync.Mutex
	events map[string]map[string]json.RawMessage
	conn   *evConn
	gap    bool
}

// New makes an empty fake.
func New() *Server {
	return &Server{Rows: map[string][]map[string]any{}, Singletons: map[string]map[string]any{}, Claims: map[string][]string{}, PublishAt: map[string]string{},
		Values: map[string]map[string]any{}, Revisions: map[string]int64{}, Published: map[string]map[string]any{},
		Secrets: map[string]string{}, StatusOf: map[string]map[string]any{}, RowStatus: map[string]map[string]any{},
		Kernel: map[string][]map[string]any{}, Ports: map[string][]string{},
		events: map[string]map[string]json.RawMessage{}}
}

func problem(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"status": status, "problems": []map[string]string{{"code": code, "message": msg}}})
}

func (s *Server) readable(path string) bool {
	if len(s.Readable) == 0 {
		return true
	}
	for _, p := range s.Readable {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// write spends one from the bucket, and takes a planned refusal. Must hold mu.
func (s *Server) write(w http.ResponseWriter) bool {
	if s.Refuse != 0 {
		problem(w, s.Refuse, "E-FAKE", "refused by the test")
		s.Refuse = 0
		return false
	}
	s.writes++
	if s.Burst > 0 && s.writes > s.Burst {
		problem(w, http.StatusTooManyRequests, "E-RATE", "over its write-rate")
		return false
	}
	return true
}

// ServeHTTP implements the API.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/addon/events" {
		s.serveEvents(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var body map[string]any
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		json.NewDecoder(r.Body).Decode(&body)
	}
	raw := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	var segs []string
	for _, p := range strings.Split(raw, "/") {
		u, _ := url.PathUnescape(p)
		segs = append(segs, u)
	}
	switch {
	case r.URL.Path == "/addon/ready":
		s.Ready++
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/addon/status":
		st, _ := body["status"].(string)
		f, _ := body["failed"].(bool)
		s.Statuses, s.Failed = append(s.Statuses, st), s.Failed || f
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/addon/secret":
		q := r.URL.Query()
		v, ok := s.Secrets[q.Get("path")+"/"+q.Get("row")+"/"+q.Get("field")]
		if !ok {
			problem(w, http.StatusForbidden, "E-SECRET", "no secret of this addon's there")
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"value": v})
	case r.URL.Path == "/addon/published":
		// The fake has one addon, so every row in Published is the caller's.
		path := strings.TrimSuffix(r.URL.Query().Get("path"), "/")
		if path == "" {
			problem(w, http.StatusBadRequest, "E-PATH", "published: ?path=")
			return
		}
		ids := []string{}
		for k := range s.Published {
			if rest, ok := strings.CutPrefix(k, path+"/"); ok && !strings.Contains(rest, "/") {
				ids = append(ids, rest)
			}
		}
		slices.Sort(ids)
		json.NewEncoder(w).Encode(map[string]any{"ids": ids})
	case r.URL.Path == "/addon/notify":
		s.Notified = append(s.Notified, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]string{"delivery": "D" + strconv.Itoa(len(s.Notified))})
	case r.URL.Path == "/addon/set-ports":
		svc, _ := body["service"].(string)
		if !slices.Contains(s.PortsGranted, svc) {
			problem(w, http.StatusForbidden, "E-GRANT", "service "+svc+" isn't granted to this addon")
			return
		}
		ports := []string{}
		if ps, ok := body["ports"].([]any); ok {
			for _, p := range ps {
				ports = append(ports, fmt.Sprint(p))
			}
		}
		s.Ports[svc] = ports
		json.NewEncoder(w).Encode(map[string]any{"ports": ports})
	case r.URL.Path == "/addon/row-status":
		path, _ := body["path"].(string)
		row, _ := body["row"].(string)
		st, _ := body["status"].(map[string]any)
		s.RowStatus[path+"/"+row] = st
		w.WriteHeader(http.StatusNoContent)
	case len(segs) >= 3 && segs[0] == "rest" && segs[len(segs)-1] == "status" && r.Method == http.MethodGet:
		key := "/" + strings.Join(segs[1:len(segs)-1], "/")
		st, ok := s.StatusOf[key]
		if !ok {
			problem(w, http.StatusNotFound, "E-ROW", "no status for "+key)
			return
		}
		json.NewEncoder(w).Encode(st)
	case r.URL.Path == "/addon/log":
		m, _ := body["message"].(string)
		l, _ := body["level"].(string)
		s.Logs = append(s.Logs, l+": "+m)
		w.WriteHeader(http.StatusNoContent)
	case len(segs) >= 2 && segs[0] == "rest" && segs[1] == "managed":
		s.managed(w, r, segs[2:], body)
	case len(segs) >= 2 && segs[0] == "rest" && r.Method == http.MethodGet:
		path := "/" + strings.Join(segs[1:], "/")
		if !s.readable(path) {
			problem(w, http.StatusForbidden, "E-PERM", "outside its read scopes")
			return
		}
		if r.URL.Query().Get("view") == "kernel" {
			rows := s.Kernel[path]
			if rows == nil {
				rows = []map[string]any{}
			}
			json.NewEncoder(w).Encode(map[string]any{"rows": rows})
			return
		}
		if row, ok := s.Singletons[path]; ok {
			json.NewEncoder(w).Encode(row)
			return
		}
		rows, ok := s.Rows[path]
		if !ok {
			// One row, by its id or name, as the box answers /rest/<path>/<selector>.
			parent, sel := path[:strings.LastIndex(path, "/")], path[strings.LastIndex(path, "/")+1:]
			for _, r := range s.Rows[parent] {
				if r["id"] == sel || r["name"] == sel {
					json.NewEncoder(w).Encode(r)
					return
				}
			}
			problem(w, http.StatusNotFound, "E-PATH", "no such object")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"rows": rows})
	default:
		problem(w, http.StatusNotFound, "E-PATH", "no such path")
	}
}

func (s *Server) managed(w http.ResponseWriter, r *http.Request, segs []string, body map[string]any) {
	switch r.Method {
	case http.MethodPatch:
		if len(segs) < 2 {
			problem(w, http.StatusNotFound, "E-PATH", "a managed write names a row")
			return
		}
		path, row := "/"+strings.Join(segs[:len(segs)-1], "/"), segs[len(segs)-1]
		key := path + "/" + row
		for f := range body {
			if !slices.Contains(s.Claims[key], f) {
				problem(w, http.StatusBadRequest, "E-CLAIM", "no claim on "+f)
				return
			}
		}
		if v := r.URL.Query().Get("if-revision"); v != "" {
			n, _ := strconv.ParseInt(v, 10, 64)
			if n != s.Revisions[key] {
				problem(w, http.StatusConflict, "E-REVISION", fmt.Sprintf("the record is at revision %d", s.Revisions[key]))
				return
			}
		}
		if !s.write(w) {
			return
		}
		if s.Values[key] == nil {
			s.Values[key] = map[string]any{}
		}
		for k, v := range body {
			if v == nil {
				delete(s.Values[key], k)
			} else {
				s.Values[key][k] = v
			}
		}
		s.Revisions[key]++
		json.NewEncoder(w).Encode(map[string]any{"revision": s.Revisions[key]})
	case http.MethodPost:
		path := "/" + strings.Join(segs, "/")
		scope, ok := s.PublishAt[path]
		if !ok {
			problem(w, http.StatusForbidden, "E-CLAIM", "may not publish here")
			return
		}
		if scope != "" {
			k, v, _ := strings.Cut(scope, "=")
			if fmt.Sprint(body[k]) != v {
				problem(w, http.StatusForbidden, "E-CLAIM", "may not publish this row here")
				return
			}
		}
		if !s.write(w) {
			return
		}
		var b [8]byte
		rand.Read(b[:])
		id := hex.EncodeToString(b[:])
		s.Published[path+"/"+id] = body
		json.NewEncoder(w).Encode(map[string]any{"id": id})
	case http.MethodDelete:
		key := "/" + strings.Join(segs, "/")
		if _, ok := s.Published[key]; !ok {
			problem(w, http.StatusNotFound, "E-ROW", "no published row")
			return
		}
		if !s.write(w) {
			return
		}
		delete(s.Published, key)
		json.NewEncoder(w).Encode(map[string]any{})
	default:
		problem(w, http.StatusMethodNotAllowed, "E-METHOD", "method")
	}
}
