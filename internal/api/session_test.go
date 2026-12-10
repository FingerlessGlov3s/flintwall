package api_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// GET /rest/session answers the caller's own facts, with the CSRF token of a web session, and a CSRF token
// of another session is not accepted (control).
func TestGetSessionWeb(t *testing.T) {
	for _, src := range []string{"192.0.2.25", "2001:db8:10::25"} {
		t.Run(src, func(t *testing.T) {
			w := newWebSock(t, nil)
			tok, csrf := w.login(src)
			h := map[string]string{api.HeaderWebToken: tok, api.HeaderWebSource: src}
			code, m := w.do(w.web, "GET", "/rest/session", h, nil)
			if code != 200 {
				t.Fatalf("GET /rest/session: %d %v", code, m)
			}
			want := map[string]any{"user": "alice", "via": "web", "source": src, "login-source": src, "local": "192.0.2.1:443", "csrf": csrf, "idle-policy": "logout", "must-change": false}
			for k, v := range want {
				if m[k] != v {
					t.Errorf("%s = %v, want %v", k, m[k], v)
				}
			}
			for _, k := range []string{"id", "started", "expires", "idle-limit", "idle-left", "commit-mode", "safe-mode", "permissions", "access", "group"} {
				if _, ok := m[k]; !ok {
					t.Errorf("no %q in %v", k, m)
				}
			}
			if sm, _ := m["safe-mode"].(map[string]any); sm["held"] != false {
				t.Errorf("safe-mode = %v", m["safe-mode"])
			}
			// The CSRF token it gave passes a POST; another session's token does not.
			w2 := newWebSock(t, nil)
			_, csrf2 := w2.login(src)
			if code, _ := w.do(w.web, "POST", "/rest/candidate", map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: m["csrf"].(string)}, map[string]any{}); code != 201 {
				t.Errorf("a POST with the session's own CSRF token: %d", code)
			}
			if code, _ := w.do(w.web, "POST", "/rest/candidate", map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf2}, map[string]any{}); code != 403 {
				t.Errorf("a POST with another session's CSRF token: %d, want 403", code)
			}
		})
	}
}

// A bearer token and a local peer with no session get their own facts, and no CSRF token.
func TestGetSessionOtherKinds(t *testing.T) {
	w := newWebSock(t, bearerAlice)
	code, m := w.do(w.web, "GET", "/rest/session", map[string]string{api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: "2001:db8::5"}, nil)
	if code != 200 || m["user"] != "alice" || m["via"] != "api" || m["source"] != "2001:db8::5" {
		t.Fatalf("a token: %d %v", code, m)
	}
	for _, k := range []string{"csrf", "id", "idle-limit", "idle-left", "expires"} {
		if _, ok := m[k]; ok {
			t.Errorf("a token's answer has %q", k)
		}
	}
	if _, ok := m["access"]; !ok {
		t.Error("a token's answer has no access")
	}
	// A local peer with no session.
	code, m = w.do(w.local, "GET", "/rest/session", nil, nil)
	if code != 200 || m["user"] != "alice" {
		t.Fatalf("a local peer: %d %v", code, m)
	}
	if _, ok := m["csrf"]; ok {
		t.Error("a local peer's answer has a CSRF token")
	}
	// A CLI session on the local socket.
	code, m = w.do(w.local, "POST", "/rest/session", map[string]string{api.HeaderVia: "cli"}, map[string]any{"via": "ssh", "source": "192.0.2.9"})
	if code != 201 {
		t.Fatalf("session start: %d %v", code, m)
	}
	id := m["id"].(string)
	code, m = w.do(w.local, "GET", "/rest/session", map[string]string{api.HeaderSession: id}, nil)
	if code != 200 || m["id"] != id || m["user"] != "alice" {
		t.Fatalf("a CLI session: %d %v", code, m)
	}
	if _, ok := m["csrf"]; ok {
		t.Error("a CLI session's answer has a CSRF token")
	}
}

// bearerAlice is a bearer lookup that knows one token.
func bearerAlice(tok string, src netip.Addr, local string) (commit.Actor, bool) {
	if tok != "goodtoken" {
		return commit.Actor{}, false
	}
	return commit.Actor{User: "alice", Group: "full", Token: "t1", Perms: commit.AllPerms()}, true
}

// access agrees with what a real request gets, for a group with path rules: one path it may write, one it
// may only read and one it may not read. Each is checked by making the request, not by reading the rule.
func TestSessionAccessAgreesWithRequests(t *testing.T) {
	for _, src := range []string{"192.0.2.30", "2001:db8::30"} {
		t.Run(src, func(t *testing.T) {
			w := newWebSock(t, nil)
			root := testbox.Admin("root")
			c := w.Candidate(root)
			w.Add(root, c, system.GroupPath, testbox.F{"name": "ruled", "path-rules": strList("/test/link:read,write", "/test/tunnel:read"),
				"permissions": strList("commit"), "login-channels": strList("web")})
			w.Add(root, c, system.UserPath, testbox.F{"name": "bob", "group": "ruled", "password": w.pw, "allowed-address": strList("192.0.2.0/24", "2001:db8::/32")})
			w.Add(root, c, "/test/link", testbox.F{"name": "lan7"})
			w.MustApply(root, c)
			code, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "bob", "password": w.pw, "source": src, "local": "192.0.2.1:443"})
			if code != 200 {
				t.Fatalf("login: %d %v", code, m)
			}
			tok, csrf := m["token"].(string), m["csrf"].(string)
			h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: src}
			code, me := w.do(w.web, "GET", "/rest/session", h, nil)
			if code != 200 {
				t.Fatalf("session: %d %v", code, me)
			}
			access, _ := me["access"].(map[string]any)
			for _, tc := range []struct{ path, want string }{{"/test/link", "write"}, {"/test/tunnel", "read"}, {"/test/policy", "none"}} {
				if got := access[tc.path]; got != tc.want {
					t.Errorf("access[%s] = %v, want %s", tc.path, got, tc.want)
				}
				get, _ := w.do(w.web, "GET", "/rest"+tc.path, h, nil)
				if readable := get == 200; readable != (tc.want != "none") {
					t.Errorf("GET %s: %d, but access says %s", tc.path, get, tc.want)
				}
			}
			cc, cand := w.do(w.web, "POST", "/rest/candidate", h, map[string]any{})
			if cc != 201 {
				t.Fatalf("candidate: %d %v", cc, cand)
			}
			hc := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: src, api.HeaderCandidate: fmt.Sprint(cand["id"])}
			// A write where access says write is taken; where it says read or none it is a permission refusal.
			if code, body := w.do(w.web, "PATCH", "/rest/test/link/lan7", hc, map[string]any{"mtu": 1400}); code != 200 {
				t.Errorf("PATCH on a path access says is writable: %d %v", code, body)
			}
			for _, path := range []string{"/rest/test/tunnel", "/rest/test/policy"} {
				if code, body := w.do(w.web, "POST", path, hc, map[string]any{"name": "x"}); code != 403 || !strings.Contains(fmt.Sprint(body), "E-PERM") {
					t.Errorf("POST %s with no write: %d %v, want 403 E-PERM", path, code, body)
				}
			}
		})
	}
}
