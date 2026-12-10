package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/logging"
	"flintwall.org/flintwall/internal/schema"
)

// The status push's side in the API (A-4720, A-4733): what a page may subscribe to on its event socket, and the
// read each watcher computes, which is the REST GET itself, run in the core with the subscriber's rights. A pushed
// answer is therefore what the page's poll would have been answered, refusals included.

// PushCapabilities are what the event socket's hello offers: "status" (a status or list read pushed as it changes)
// and "log" (a live tail of the log), when the box follows its log.
func pushCapabilities(r *commit.PushReg) []string {
	out := []string{"status"}
	if r.CanFollow() {
		out = append(out, "log")
	}
	// The History's live tail (A-4805): the log's follow and the connection log's together.
	if r.CanFollowHistory() {
		out = append(out, "history")
	}
	return out
}

// readWriter is the answer of a read the core makes for itself.
type readWriter struct {
	h    http.Header
	code int
	buf  bytes.Buffer
}

func (w *readWriter) Header() http.Header         { return w.h }
func (w *readWriter) Write(b []byte) (int, error) { return w.buf.Write(b) }
func (w *readWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

// PushRead answers a GET of /rest<path>?<query> as the actor, through the same handlers as the API: the status and
// the body. Only the reads pushTarget lets through come here.
func (s *Server) PushRead(ctx context.Context, a commit.Actor, path, query string) (int, []byte) {
	u := "/rest" + path
	if query != "" {
		u += "?" + query
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return http.StatusBadRequest, problemBytes(http.StatusBadRequest, "E-PATH", "path", err.Error())
	}
	r.Header.Set(HeaderBackground, "1")
	w := &readWriter{h: http.Header{}}
	segs, ok := splitPath(r)
	if !ok || len(segs) < 2 {
		return http.StatusNotFound, problemBytes(http.StatusNotFound, "E-PATH", "path", "no such path")
	}
	segs = segs[1:]
	// What the API checks before a GET's route: a session that may read at all.
	if !a.Can(commit.PermRead) {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "permission", Path: r.URL.Path, Message: "this user can't read"})
	} else if segs[0] == "alarm" {
		s.onAlarm(w, r, a, segs[1:])
	} else {
		s.onObject(w, r, a, segs)
	}
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.code, w.buf.Bytes()
}

func problemBytes(status int, code, rule, msg string) []byte {
	b, _ := problemJSON(status, schema.Problem{Severity: schema.SevError, Code: code, Rule: rule, Message: msg})
	return b
}

// pushTarget says whether a subscription's read can be pushed, and gives its path and query in the one form the
// registry keys them by (the same read asked twice is one watcher). A status subscription is a GET of an object's
// rows, a row, a view, or their status, or of the alarms; never an action, a personal object (a person's own) or
// anything that changes something. A log subscription is the log with a filter; its times, cursor and size are the
// page's own reads' business and are left out.
func (s *Server) pushTarget(kind, path, query string) (p, q string, prob *schema.Problem) {
	refuse := func(msg string) (string, string, *schema.Problem) {
		return "", "", &schema.Problem{Severity: schema.SevError, Code: "E-EVENTS-4", Rule: "events", Path: path, Message: msg}
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || len(path) > 1024 || len(query) > 4096 {
		return refuse("a live read names a path of the API, after /rest")
	}
	vals, err := url.ParseQuery(query)
	if err != nil {
		return refuse("the query can't be read: " + err.Error())
	}
	u, err := url.Parse("/rest" + path)
	if err != nil {
		return refuse("the path can't be read: " + err.Error())
	}
	segs, ok := splitPath(&http.Request{URL: u})
	if !ok || len(segs) < 2 {
		return refuse("the path can't be read")
	}
	segs = segs[1:]
	if kind == "log" {
		if len(segs) != 1 || segs[0] != "log" {
			return refuse("a live tail is of the log, /log")
		}
		for _, k := range []string{"since", "until", "after", "limit", "sort", "fields", "before"} {
			vals.Del(k)
		}
		m := map[string]string{}
		for k, v := range vals {
			if len(v) > 0 {
				m[k] = v[0]
			}
		}
		if _, err := logging.FilterOf(m); err != nil {
			return refuse(err.Error())
		}
		return "/log", vals.Encode(), nil
	}
	if kind == "history" {
		if len(segs) != 2 || segs[0] != "firewall" || segs[1] != "history" {
			return refuse("a live history is of the firewall's history, /firewall/history")
		}
		q, err := commit.HistoryQuery(vals.Encode())
		if err != nil {
			return refuse(err.Error())
		}
		return "/firewall/history", q, nil
	}
	if kind != "status" {
		return refuse("a live read is of kind status, log or history")
	}
	if len(segs) == 1 && segs[0] == "alarm" {
		return path, vals.Encode(), nil
	}
	o, rest := s.reg.Match(segs)
	if o == nil {
		return refuse("no object at this path")
	}
	if o.Personal {
		return refuse("a personal object is not pushed: the window reads it")
	}
	switch {
	case len(rest) == 0:
	case len(rest) == 1 && rest[0] != "action" && rest[0] != "move":
	case len(rest) == 2 && rest[1] == "status":
	default:
		return refuse("only a list, a row, or their status is pushed")
	}
	return path, vals.Encode(), nil
}

// pushMsg is a page's subscribe, unsubscribe or resync.
type pushMsg struct {
	Subs []struct {
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Path  string `json:"path"`
		Query string `json:"query"`
		Every int    `json:"every"`
	} `json:"subs"`
	IDs []string `json:"ids"`
}

// onPushMsg handles one of the page's subscription messages.
func (s *Server) onPushMsg(ps *commit.PushSock, typ string, raw []byte) {
	var m pushMsg
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	switch typ {
	case "subscribe":
		for _, sub := range m.Subs {
			if sub.ID == "" || len(sub.ID) > 64 {
				continue
			}
			kind := sub.Kind
			if kind == "" {
				kind = "status"
			}
			p, q, prob := s.pushTarget(kind, sub.Path, sub.Query)
			if prob != nil {
				ps.Refuse(kind, sub.ID, http.StatusBadRequest, prob.Code, prob.Message)
				continue
			}
			req := commit.PushReq{ID: sub.ID, Kind: kind, Path: p, Query: q, Every: sub.Every}
			if kind == "log" {
				vals, _ := url.ParseQuery(q)
				fm := map[string]string{}
				for k, v := range vals {
					fm[k] = v[0]
				}
				req.Filter, _ = logging.FilterOf(fm)
			}
			ps.Subscribe(req)
		}
	case "unsubscribe":
		ps.Unsubscribe(m.IDs)
	case "resync":
		ps.Resync(m.IDs)
	}
}
