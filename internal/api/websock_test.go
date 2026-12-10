package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

const webUID = 990

type webSock struct {
	*testbox.Box
	t       *testing.T
	srv     *api.Server
	web     http.Handler
	local   http.Handler
	pw      string
	reports []json.RawMessage
}

func noCertRef(o schema.Object) *schema.Object {
	o.Fields = append([]schema.Field(nil), o.Fields...)
	for i := range o.Fields {
		if o.Fields[i].Name == "certificate" {
			o.Fields[i].Type = schema.String(64)
			o.Fields[i].Default = "management"
		}
	}
	return &o
}

func newWebSock(t *testing.T, bearer func(string, netip.Addr, string) (commit.Actor, bool)) *webSock {
	t.Helper()
	return newWebSockTuned(t, bearer)
}

// newWebSockTuned is newWebSock with the engine's options adjusted before its second start.
func newWebSockTuned(t *testing.T, bearer func(string, netip.Addr, string) (commit.Actor, bool), tune ...func(*commit.Options)) *webSock {
	t.Helper()
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService)}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	for _, f := range tune {
		f(&b.Options)
	}
	b.Restart()
	srv, err := api.New(b.Engine, func(r *http.Request) (commit.Actor, error) {
		return commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms()}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &webSock{Box: b, t: t, srv: srv, pw: "Pw-aaaaaaaaaaaaaaaaaaaa1"}
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": w.pw, "allowed-address": []any{"192.0.2.0/24", "2001:db8::/32"}})
	b.MustApply(root, c)
	w.web = srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(r *http.Request) (int, bool) {
		if v := r.Header.Get("X-Test-Peer"); v != "" {
			n := 0
			for _, c := range v {
				n = n*10 + int(c-'0')
			}
			return n, true
		}
		return webUID, true
	}, Challenge: func(tok string) (string, bool) { return tok + ".key", tok == "abc" },
		OnReport: func(m json.RawMessage) { w.reports = append(w.reports, m) }, Bearer: bearer})
	w.local = srv.Handler()
	return w
}

func (w *webSock) do(h http.Handler, method, path string, hdr map[string]string, body any) (int, map[string]any) {
	w.t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	r := httptest.NewRequest(method, "http://core"+path, rd)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var m map[string]any
	json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func (w *webSock) login(src string) (token, csrf string) {
	w.t.Helper()
	code, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": src, "local": "192.0.2.1:443"})
	if code != 200 {
		w.t.Fatalf("login: %d %v", code, m)
	}
	return m["token"].(string), m["csrf"].(string)
}

// Only the web process's uid gets anywhere on the web socket (A-1531); another uid is refused and
// audited, and the process's own request is the control.
func TestWebSocketPeerCheck(t *testing.T) {
	w := newWebSock(t, nil)
	for _, peer := range []string{"0", "1000", "989", "991"} {
		code, _ := w.do(w.web, "POST", "/web/login", map[string]string{"X-Test-Peer": peer}, map[string]any{"name": "alice", "password": w.pw, "source": "192.0.2.10"})
		if code != 403 {
			t.Errorf("peer uid %s: %d, want 403", peer, code)
		}
		if code, _ := w.do(w.web, "GET", "/web/acme/abc", map[string]string{"X-Test-Peer": peer}, nil); code != 403 {
			t.Errorf("peer uid %s on acme: %d", peer, code)
		}
	}
	if !w.HasAudit("web.socket-refused") {
		t.Error("a refused peer is not in the audit log")
	}
	if code, _ := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": "192.0.2.10"}); code != 200 {
		t.Errorf("the web uid: %d", code)
	}
}

// A request on the web socket carries no session, channel or identity of a client's own: what it
// says in X-Flintwall-Session and -Via is dropped and the token decides. The audit shows via web.
func TestWebSocketIgnoresClientIdentity(t *testing.T) {
	w := newWebSock(t, nil)
	tok, csrf := w.login("2001:db8::7")
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderVia: "cli", api.HeaderSession: "01JFORGED00000000000000000", api.HeaderWebSource: "203.0.113.9"}
	// The request's own address is held to the user's allowed-address: 203.0.113.9 is outside it (A-3490).
	if code, m := w.do(w.web, "POST", "/rest/candidate", h, map[string]any{}); code != 403 {
		t.Fatalf("a request from an address outside allowed-address: %d %v, want 403", code, m)
	}
	h[api.HeaderWebSource] = "192.0.2.77"
	code, m := w.do(w.web, "POST", "/rest/candidate", h, map[string]any{})
	if code != 201 {
		t.Fatalf("candidate: %d %v", code, m)
	}
	found := false
	for _, e := range w.Audit() {
		if e.Via == "web" && e.User == "alice" && strings.Contains(e.Event, "candidate") {
			found = true
			if e.Source != "192.0.2.77" {
				t.Errorf("source in the audit = %q, want the request's own, not the login's", e.Source)
			}
		}
		if e.Via == "cli" && strings.Contains(e.Event, "candidate") {
			t.Errorf("a forged channel reached the audit log: %+v", e)
		}
	}
	if !found {
		t.Errorf("no candidate event from web in %+v", w.Audit())
	}
	// No token, a dead token and a bearer token with none configured are all 401.
	for _, hh := range []map[string]string{nil, {api.HeaderWebToken: "nope"}, {api.HeaderWebBearer: "t", api.HeaderWebSource: "192.0.2.1"}} {
		if code, _ := w.do(w.web, "GET", "/rest/system/user", hh, nil); code != 401 {
			t.Errorf("%v: %d, want 401", hh, code)
		}
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", map[string]string{api.HeaderWebToken: tok}, nil); code != 200 {
		t.Errorf("the live token: %d", code)
	}
}

// The CSRF token is compared in the core, and a web session is made by a login only.
func TestWebSocketCSRFAndSessionCreation(t *testing.T) {
	w := newWebSock(t, nil)
	tok, csrf := w.login("192.0.2.10")
	post := func(c string) int {
		h := map[string]string{api.HeaderWebToken: tok}
		if c != "" {
			h[api.HeaderCSRF] = c
		}
		code, _ := w.do(w.web, "POST", "/rest/candidate", h, map[string]any{})
		return code
	}
	for _, bad := range []string{"", "wrong", csrf + "x", csrf[:len(csrf)-1]} {
		if c := post(bad); c != 403 {
			t.Errorf("CSRF %q: %d, want 403", bad, c)
		}
	}
	if c := post(csrf); c != 201 {
		t.Errorf("the right CSRF token: %d", c)
	}
	// A GET needs none.
	if code, _ := w.do(w.web, "GET", "/rest/system/user", map[string]string{api.HeaderWebToken: tok}, nil); code != 200 {
		t.Errorf("GET: %d", code)
	}
	// POST /rest/session would make a second, unrecorded session: refused.
	if code, _ := w.do(w.web, "POST", "/rest/session", map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf}, map[string]any{"via": "ssh"}); code != 403 {
		t.Errorf("POST /rest/session: %d", code)
	}
	// DELETE /rest/session ends this session, and the token stops working.
	if code, _ := w.do(w.web, "DELETE", "/rest/session", map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf}, nil); code != 200 {
		t.Errorf("DELETE /rest/session: %d", code)
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", map[string]string{api.HeaderWebToken: tok}, nil); code != 401 {
		t.Errorf("after the session ended: %d", code)
	}
}

// A client of the local socket can't be web (T-WEB-7): its declared channel is not honoured, and a
// web session's id, which any user can read in the session list, is no way in on that socket.
func TestLocalSocketCannotClaimWeb(t *testing.T) {
	w := newWebSock(t, nil)
	tok, _ := w.login("192.0.2.10")
	v, ok := w.Engine.WebSessionByToken(tok)
	if !ok {
		t.Fatal("no web session")
	}
	// Declaring via=web on a session start: the session is not web.
	code, m := w.do(w.local, "POST", "/rest/session", map[string]string{api.HeaderVia: "web"}, map[string]any{"via": "web", "source": "192.0.2.10"})
	if code != 201 || m["via"] == "web" {
		t.Errorf("a local session start: %d, via %v", code, m["via"])
	}
	// The web session's id, sent on the local socket: refused, though the user is the same.
	if code, _ := w.do(w.local, "GET", "/rest/system/user", map[string]string{api.HeaderSession: v.ID}, nil); code != 401 {
		t.Errorf("a web session id on the local socket: %d, want 401", code)
	}
	// The control: a session the local socket made is accepted there.
	if id, _ := m["id"].(string); id != "" {
		if code, _ := w.do(w.local, "GET", "/rest/system/user", map[string]string{api.HeaderSession: id}, nil); code != 200 {
			t.Errorf("a local session id on the local socket: %d", code)
		}
	}
	// And the local socket does not serve the web routes.
	if code, _ := w.do(w.local, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": "192.0.2.10"}); code == 200 {
		t.Error("the local socket served /web/login")
	}
}

// Bearer tokens (A-1561) reach the API through the core's Bearer function, with the source the web
// process vouched for; the function says no, or is absent, and it is 401.
func TestWebSocketBearer(t *testing.T) {
	var gotSrc netip.Addr
	w := newWebSock(t, func(tok string, src netip.Addr, _ string) (commit.Actor, bool) {
		gotSrc = src
		if tok != "goodtoken" {
			return commit.Actor{}, false
		}
		return commit.Actor{User: "alice", Perms: commit.AllPerms()}, true
	})
	h := func(tok, src string) map[string]string {
		return map[string]string{api.HeaderWebBearer: tok, api.HeaderWebSource: src}
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", h("goodtoken", "::ffff:192.0.2.5"), nil); code != 200 {
		t.Errorf("good token: %d", code)
	}
	if gotSrc != netip.MustParseAddr("192.0.2.5") {
		t.Errorf("source passed on = %v, want the unmapped address", gotSrc)
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", h("bad", "2001:db8::5"), nil); code != 401 {
		t.Errorf("bad token: %d", code)
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", h("goodtoken", "not-an-ip"), nil); code != 401 {
		t.Errorf("no usable source: %d", code)
	}
}

// A user who must give a second factor gets nothing else until it is given, on the web as on SSH
// (A-502): the REST routes refuse, and the enrolment endpoints are the way forward.
func TestWebSocketSecondFactorGate(t *testing.T) {
	w := newWebSock(t, nil)
	root := testbox.Admin("root")
	c := w.Candidate(root)
	if !w.Set(root, c, system.UserPath, "alice", testbox.F{"totp-required": true}) {
		t.Fatal("set totp-required")
	}
	w.MustApply(root, c)
	code, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": "192.0.2.10"})
	if code != 200 || m["second-factor"] != "enrol" {
		t.Fatalf("login: %d %v", code, m)
	}
	tok := m["token"].(string)
	if code, body := w.do(w.web, "GET", "/rest/system/user", map[string]string{api.HeaderWebToken: tok}, nil); code != 403 {
		t.Errorf("a REST read before the second factor: %d %v, want 403", code, body)
	}
	csrf := m["csrf"].(string)
	code, out := w.do(w.web, "POST", "/rest/system/user/alice/action/enrol-totp", map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf}, map[string]any{"current-password": w.pw})
	if code != 200 || out["secret"] == nil {
		t.Errorf("enrol-totp: %d %v", code, out)
	}
}

// The ACME route answers from the core, the report route takes the process's state, and the session
// route gives the page what it shows.
func TestWebSocketMiscRoutes(t *testing.T) {
	w := newWebSock(t, nil)
	if code, m := w.do(w.web, "GET", "/web/acme/abc", nil, nil); code != 200 || m["response"] != "abc.key" {
		t.Errorf("acme: %d %v", code, m)
	}
	if code, _ := w.do(w.web, "GET", "/web/acme/zzz", nil, nil); code != 404 {
		t.Errorf("unknown token: %d", code)
	}
	if code, _ := w.do(w.web, "POST", "/web/report", nil, map[string]any{"counters": map[string]int{"host": 3}}); code != 200 || len(w.reports) != 1 {
		t.Errorf("report: %d, %d reports", code, len(w.reports))
	}
	tok, csrf := w.login("192.0.2.10")
	code, m := w.do(w.web, "GET", "/web/session", map[string]string{api.HeaderWebToken: tok}, nil)
	if code != 200 || m["user"] != "alice" || m["csrf"] != csrf || m["source"] != "192.0.2.10" {
		t.Errorf("session: %d %v", code, m)
	}
	if code, _ := w.do(w.web, "GET", "/web/session", map[string]string{api.HeaderWebToken: "nope"}, nil); code != 401 {
		t.Errorf("session with a dead token: %d", code)
	}
	if code, _ := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": "wrong", "source": "192.0.2.10"}); code != 401 {
		t.Errorf("wrong password: %d", code)
	}
}
