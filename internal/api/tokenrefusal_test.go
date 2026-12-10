package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// detailOf is the detail of a problem document, "" when the body is not one.
func detailOf(body string) string {
	var m struct {
		Detail string `json:"detail"`
	}
	json.Unmarshal([]byte(body), &m)
	return m.Detail
}

// MCP-11: a refused token answered 401 with the detail ": log in first", an empty place before the colon.
// Every refusal reason, on the IPv4 and the IPv6 socket, now has the one sentence, never empty and never
// starting with a colon. The control is the good token, which is served. The expected sentence is the one
// the web socket's REST 401 gives, written out here and not read from the code.
func TestEveryTokenRefusalHasTheSameNonEmptyDetail(t *testing.T) {
	const want = "log in first"
	ts := newTokenServer(t)
	ts.setup()
	root := testbox.Admin("root")
	set := func(path, id string, f testbox.F) {
		c := ts.b.Candidate(root)
		ts.b.Set(root, c, path, id, f)
		ts.b.MustApply(root, c)
	}
	type reason struct {
		name string
		do   func(sock string) (int, string)
	}
	var reasons []reason
	add := func(name string, do func(sock string) (int, string)) { reasons = append(reasons, reason{name, do}) }
	plain := func(tok string, extra map[string]string, query string) func(string) (int, string) {
		return func(sock string) (int, string) { return ts.get(sock, "/rest/test/link"+query, tok, extra) }
	}
	good := ts.token("good", nil)
	outside := ts.token("outside", testbox.F{"allowed-from": strList("192.0.2.0/24")})
	disabled := ts.token("disabled", nil)
	short := ts.token("short", testbox.F{"expires": "2h"})
	userOff := ts.token("useroff", nil)
	add("source outside allowed-from", plain(outside, nil, ""))
	add("wrong secret", plain(wrongToken(good), nil, ""))
	add("unknown token", plain("fwt_AAAAAAAAAAAAAAAA_"+strings.Repeat("A", 43), nil, ""))
	add("not a token", plain("nonsense", nil, ""))
	add("no bearer at all", plain("", nil, ""))
	add("token in the query string", plain(good, nil, "?access_token="+good))
	add("token in a cookie", plain(good, map[string]string{"Cookie": "token=" + good}, ""))
	set(system.TokenPath, "disabled", testbox.F{"disabled": true})
	add("token disabled", plain(disabled, nil, ""))
	ts.b.Clock.Advance(3 * time.Hour)
	add("token expired", plain(short, nil, ""))
	// The user is disabled last, as it ends every token of theirs: the control comes first.
	for sock := range ts.addrs {
		if code, body := ts.get(sock, "/rest/test/link", good, nil); code != http.StatusOK {
			t.Fatalf("%s: control, the good token: %d %s", sock, code, body)
		}
		ts.b.Clock.Advance(20 * time.Minute)
	}
	for sock := range ts.addrs {
		for _, r := range reasons {
			code, body := r.do(sock)
			ts.b.Clock.Advance(20 * time.Minute) // out of the lockout window
			d := detailOf(body)
			if code != http.StatusUnauthorized || d != want || strings.HasPrefix(d, ":") || d == "" {
				t.Errorf("%s, %s: %d, detail %q, want 401 and %q (%s)", sock, r.name, code, d, want, body)
			}
		}
	}
	set(system.UserPath, "mona", testbox.F{"disabled": true})
	_ = userOff
	for sock := range ts.addrs {
		code, body := ts.get(sock, "/rest/test/link", userOff, nil)
		ts.b.Clock.Advance(20 * time.Minute)
		if d := detailOf(body); code != http.StatusUnauthorized || d != want {
			t.Errorf("%s, user disabled: %d, detail %q, want 401 and %q", sock, code, d, want)
		}
	}
}

// The web socket's two ways in for a bearer token, REST and MCP, answer a refused token with the same
// sentence, with a good token served on each (the control), for IPv4 and IPv6 sources.
func TestWebSocketTokenRefusalDetail(t *testing.T) {
	bearer := func(tok string, src netip.Addr, local string) (commit.Actor, bool) {
		if tok != "goodtoken" {
			return commit.Actor{}, false
		}
		return commit.Actor{User: "alice", Token: "ci-bot", Perms: commit.AllPerms()}, true
	}
	w := newWebSock(t, bearer)
	hook := func(rw http.ResponseWriter, r *http.Request, a commit.Actor) { rw.WriteHeader(http.StatusOK) }
	with := w.srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(*http.Request) (int, bool) { return webUID, true }, Bearer: bearer, MCP: hook})
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		for _, path := range []string{"/mcp", "/rest/system/user"} {
			do := func(tok string) *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "http://core"+path, strings.NewReader(`{}`))
				r.Header.Set(api.HeaderWebBearer, tok)
				r.Header.Set(api.HeaderWebSource, src)
				rec := httptest.NewRecorder()
				with.ServeHTTP(rec, r)
				return rec
			}
			if rec := do("goodtoken"); rec.Code == http.StatusUnauthorized {
				t.Errorf("%s %s: control, the good token: %d %s", src, path, rec.Code, rec.Body)
			}
			rec := do("bad")
			if d := detailOf(rec.Body.String()); rec.Code != 401 || d != "log in first" {
				t.Errorf("%s %s: %d, detail %q", src, path, rec.Code, d)
			}
		}
	}
}
