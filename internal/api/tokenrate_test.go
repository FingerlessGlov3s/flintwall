package api_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A-5711 on the core's web socket: a valid token's REST and MCP requests come out of one bucket, and over
// it each is answered 429 with Retry-After and E-TOKEN-10 before the handler or the MCP hook runs; another
// token is served (the control). The expected results come from the rate set here (60 a minute, burst 2).
// Both families of source.
func TestWebSocketTokenRate(t *testing.T) {
	bearer := func(tok string, src netip.Addr, local string) (commit.Actor, bool) {
		switch tok {
		case "tokA":
			return commit.Actor{User: "alice", Token: "alice/a", TokenID: "AAAAAAAAAAAAAAAA", Perms: commit.AllPerms()}, true
		case "tokB":
			return commit.Actor{User: "alice", Token: "alice/b", TokenID: "BBBBBBBBBBBBBBBB", Perms: commit.AllPerms()}, true
		}
		return commit.Actor{}, false
	}
	w := newWebSock(t, bearer)
	root := testbox.Admin("root")
	c := w.Candidate(root)
	if !w.Set(root, c, system.APIServicePath, schema.SingletonID, testbox.F{"token-request-rate": 60, "token-request-burst": 2}) {
		t.Fatal("set the token rate")
	}
	w.MustApply(root, c)
	hooked := 0
	h := w.srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(*http.Request) (int, bool) { return webUID, true }, Bearer: bearer,
		MCP: func(rw http.ResponseWriter, r *http.Request, a commit.Actor) { hooked++; rw.WriteHeader(200) }})
	do := func(method, path, tok, src string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://core"+path, strings.NewReader(`{}`))
		r.Header.Set(api.HeaderWebBearer, tok)
		r.Header.Set(api.HeaderWebSource, src)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for i, src := range []string{"192.0.2.5", "2001:db8::5"} {
		if i == 1 {
			w.Clock.Advance(5 * 60e9) // a fresh bucket's worth of time
		}
		hooked = 0
		if rec := do("GET", "/rest/status", "tokA", src); rec.Code != 200 {
			t.Fatalf("%s: the first REST request: %d %s", src, rec.Code, rec.Body)
		}
		if rec := do("POST", "/mcp", "tokA", src); rec.Code != 200 || hooked != 1 {
			t.Fatalf("%s: the second, on /mcp: %d, hooked %d", src, rec.Code, hooked)
		}
		for _, p := range [][2]string{{"GET", "/rest/status"}, {"POST", "/mcp"}} {
			rec := do(p[0], p[1], "tokA", src)
			if rec.Code != 429 || rec.Header().Get("Retry-After") != "1" || !strings.Contains(rec.Body.String(), "E-TOKEN-10") {
				t.Errorf("%s: %s over the burst of 2: %d Retry-After %q %s, want 429, 1 and E-TOKEN-10", src, p[1], rec.Code, rec.Header().Get("Retry-After"), rec.Body)
			}
		}
		if hooked != 1 {
			t.Errorf("%s: a request over the rate reached the MCP hook", src)
		}
		if rec := do("GET", "/rest/status", "tokB", src); rec.Code != 200 {
			t.Errorf("%s: control: another token, %d", src, rec.Code)
		}
		w.Clock.Advance(1e9)
		if rec := do("GET", "/rest/status", "tokA", src); rec.Code != 200 {
			t.Errorf("%s: a second later the same token: %d", src, rec.Code)
		}
	}
}
