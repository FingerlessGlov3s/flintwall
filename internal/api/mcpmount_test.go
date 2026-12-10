package api_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
)

// The core's /mcp case (A-5602): the bearer token is resolved by the same function as /rest/, so a
// good one reaches the hook with the actor it stands for, and a bad or missing one is a 401 that asks
// for a bearer token and never reaches the hook. A session token is no credential on /mcp, and with
// no hook plugged in the path does not exist. Both families of source.
func TestWebSocketMCPMount(t *testing.T) {
	var bearerCalls int
	bearer := func(tok string, src netip.Addr, local string) (commit.Actor, bool) {
		bearerCalls++
		if tok != "goodtoken" {
			return commit.Actor{}, false
		}
		return commit.Actor{User: "alice", Token: "ci-bot", Perms: commit.AllPerms()}, true
	}
	w := newWebSock(t, bearer)
	var got []commit.Actor
	var methods []string
	hook := func(rw http.ResponseWriter, r *http.Request, a commit.Actor) {
		got = append(got, a)
		methods = append(methods, r.Method)
		if r.Method != http.MethodPost {
			rw.Header().Set("Allow", "POST")
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		rw.WriteHeader(http.StatusOK)
	}
	with := w.srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(*http.Request) (int, bool) { return webUID, true }, Bearer: bearer, MCP: hook})

	do := func(h http.Handler, method string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://core/mcp", strings.NewReader(`{}`))
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		got, methods = nil, nil
		good := map[string]string{api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: src}
		if rec := do(with, "POST", good); rec.Code != 200 {
			t.Fatalf("%s: good token: %d", src, rec.Code)
		}
		if len(got) != 1 || got[0].User != "alice" || got[0].Token != "ci-bot" || got[0].Via != "api" || got[0].Source != src {
			t.Errorf("%s: the hook saw %+v, want alice, token ci-bot, via api, source %s", src, got, src)
		}
		// Any other method still reaches the hook, which answers it.
		if rec := do(with, "GET", good); rec.Code != 405 || rec.Header().Get("Allow") != "POST" {
			t.Errorf("%s: GET: %d, Allow %q, want 405 from the hook", src, rec.Code, rec.Header().Get("Allow"))
		}
		n, calls := len(got), bearerCalls
		for what, hdr := range map[string]map[string]string{
			"bad token":    {api.HeaderWebBearer: "bad", api.HeaderWebSource: src},
			"no source":    {api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: "not-an-ip"},
			"no token":     {api.HeaderWebSource: src},
			"session only": {api.HeaderWebToken: "sess", api.HeaderWebSource: src},
		} {
			rec := do(with, "POST", hdr)
			if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("%s: %s: %d, WWW-Authenticate %q, want 401 and Bearer", src, what, rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
		}
		if len(got) != n {
			t.Errorf("%s: a refused request reached the hook", src)
		}
		// The bad token and the unusable source went through the same check as /rest/ (two calls); the
		// requests with no token never asked it.
		if bearerCalls-calls != 1 {
			t.Errorf("%s: the bearer check ran %d times for the refused requests, want 1 (bad token; the bad source is refused before it)", src, bearerCalls-calls)
		}
	}

	// A bad token on /rest/ answers 401 with WWW-Authenticate: Bearer too, as /mcp does.
	r := httptest.NewRequest("GET", "http://core/rest/system/user", nil)
	r.Header.Set(api.HeaderWebBearer, "bad")
	r.Header.Set(api.HeaderWebSource, "192.0.2.5")
	rec := httptest.NewRecorder()
	with.ServeHTTP(rec, r)
	r.Header.Set(api.HeaderWebBearer, "goodtoken") // the control: the good token is served with no challenge
	ok := httptest.NewRecorder()
	with.ServeHTTP(ok, r)
	if ok.Code != 200 || ok.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("rest good token: %d, WWW-Authenticate %q, want 200 and none", ok.Code, ok.Header().Get("WWW-Authenticate"))
	}
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("rest bad token: %d, WWW-Authenticate %q, want 401 and Bearer", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// No hook: 404 even with a good token, where /rest/ answers with it (the control).
	good := map[string]string{api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: "192.0.2.5"}
	if rec := do(w.web, "POST", good); rec.Code != 404 {
		t.Errorf("no hook: %d, want 404", rec.Code)
	}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", good, nil); code != 200 {
		t.Errorf("control: /rest with the same token: %d", code)
	}
	// Only the web process reaches it.
	deny := w.srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(*http.Request) (int, bool) { return 1000, true }, Bearer: bearer, MCP: hook})
	if rec := do(deny, "POST", good); rec.Code != 403 {
		t.Errorf("another uid: %d, want 403", rec.Code)
	}
}
