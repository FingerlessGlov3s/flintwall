package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"time"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

func hasShellStart(w *webSock) bool {
	for _, e := range w.Audit() {
		if e.Event == "shell.start" {
			return true
		}
	}
	return false
}

// A web session reaches the root shell only while the web service's web-shell is on, and it is
// off by default. Deny: the shell is refused, with nothing audited as started. Control: with the
// setting on the gate lets the request through (it fails later, as the test box has no terminal to hand
// over), and a CLI session on the local socket gets past the gate with the setting off.
func TestWebSessionShellGate(t *testing.T) {
	w := newWebSock(t, nil)
	tok, csrf := w.login("192.0.2.10")
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf}
	code, m := w.do(w.web, "POST", "/rest/system/shell/action/command", h, map[string]any{"command": "id"})
	if code != 403 || !strings.Contains(toString(m), "web-shell") {
		t.Errorf("shell command with web-shell off: %d %v, want 403 naming web-shell", code, m)
	}
	if w.HasAudit("shell.command") {
		t.Error("a shell command is on the record as started with web-shell off")
	}
	code, m = w.do(w.web, "POST", "/rest/system/shell/open", h, nil)
	if code != 403 || !strings.Contains(strings.ToLower(toString(m)), "web-shell") {
		t.Errorf("shell open with web-shell off: %d %v, want 403 naming web-shell", code, m)
	}
	if hasShellStart(w) {
		t.Error("a shell start is on the record with web-shell off")
	}
	// Control: a CLI session on the local socket is not held by the web setting.
	_, cli := w.do(w.local, "POST", "/rest/session", nil, map[string]any{})
	id, _ := cli["id"].(string)
	if id == "" {
		t.Fatalf("no cli session: %v", cli)
	}
	// A request that did not ask for the relay starts no shell; the one that did is the control.
	code, m = w.do(w.local, "POST", "/rest/system/shell/open", map[string]string{api.HeaderSession: id}, nil)
	if code != 400 || !strings.Contains(toString(m), "E-SHELL") || hasShellStart(w) {
		t.Errorf("shell open with no upgrade: %d %v, started: %v", code, m, hasShellStart(w))
	}
	w.do(w.local, "POST", "/rest/system/shell/open", map[string]string{api.HeaderSession: id, "Upgrade": "flintwall-shell", "Connection": "Upgrade"}, nil)
	if !hasShellStart(w) {
		t.Error("control: a CLI session that asked for the relay did not get past the gate")
	}
}

func TestWebSessionShellGateOn(t *testing.T) {
	w := newWebSock(t, nil)
	root := testbox.Admin("root")
	c := w.Candidate(root)
	if !w.Set(root, c, "/system/service/web", schema.SingletonID, testbox.F{"web-shell": true}) {
		t.Fatal("web-shell is not a setting")
	}
	w.MustApply(root, c)
	tok, csrf := w.login("192.0.2.10")
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, "Upgrade": "flintwall-shell", "Connection": "Upgrade"}
	code, m := w.do(w.web, "POST", "/rest/system/shell/open", h, nil)
	if code == 403 && strings.Contains(toString(m), "web-shell") {
		t.Errorf("web-shell on still refused: %v", m)
	}
	if !hasShellStart(w) {
		t.Error("with web-shell on, the shell start is not on the record")
	}
}

func toString(m map[string]any) string {
	var sb strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			sb.WriteString(x + " ")
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(m)
	return sb.String()
}

// A token can't make sessions. Deny: 40 session requests with a token, then the user's web
// login still works. Control: a CLI session on the local socket can still be made.
func TestTokenCannotMakeSessions(t *testing.T) {
	var w *webSock
	w = newWebSock(t, func(tok string, src netip.Addr, _ string) (commit.Actor, bool) {
		if tok != "good" {
			return commit.Actor{}, false
		}
		a := w.Engine.ActorForSession("alice")
		a.Via, a.Token = "api", "monitor"
		return a, true
	})
	h := map[string]string{api.HeaderWebBearer: "good", api.HeaderWebSource: "192.0.2.5"}
	made := 0
	for i := 0; i < 40; i++ {
		if code, _ := w.do(w.web, "POST", "/rest/session", h, map[string]any{}); code == 201 {
			made++
		}
	}
	if made != 0 {
		t.Errorf("a token made %d sessions", made)
	}
	if _, err := w.Engine.WebLogin(commit.WebLoginRequest{Name: "alice", Password: w.pw, Source: "192.0.2.10", Local: "192.0.2.1:443"}); err != nil {
		t.Errorf("the user's web login after the token's requests: %v", err)
	}
	if code, _ := w.do(w.local, "POST", "/rest/session", nil, map[string]any{}); code != 201 {
		t.Errorf("control: a person's session: %d", code)
	}
}

func (w *webSock) watch(h http.Handler, hdr map[string]string) {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("GET", "http://core/rest/session/watch", nil).WithContext(ctx)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	done := make(chan struct{})
	go func() { h.ServeHTTP(httptest.NewRecorder(), r); close(done) }()
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done
}

// A watch through the web that drops (a reload, a lost connection) does not end the web session.
// Control: the same on the local socket ends the CLI session, as the CLI relies on.
func TestWebWatchDoesNotEndTheSession(t *testing.T) {
	w := newWebSock(t, nil)
	tok, _ := w.login("192.0.2.10")
	w.watch(w.web, map[string]string{api.HeaderWebToken: tok})
	if _, ok := w.Engine.WebSessionByToken(tok); !ok {
		t.Error("a dropped watch ended the web session")
	}
	_, m := w.do(w.local, "POST", "/rest/session", nil, map[string]any{})
	id, _ := m["id"].(string)
	w.watch(w.local, map[string]string{api.HeaderSession: id})
	if _, ok := w.Engine.SessionInfo(id); ok {
		t.Error("control: a dropped watch on the local socket left the CLI session")
	}
}

// The box's address the web process vouches for reaches the token check, and a link-local
// source keeps its zone.
func TestBearerGetsLocalAddressAndZone(t *testing.T) {
	var gotSrc netip.Addr
	var gotLocal string
	w := newWebSock(t, func(tok string, src netip.Addr, local string) (commit.Actor, bool) {
		gotSrc, gotLocal = src, local
		return commit.Actor{User: "alice", Perms: commit.AllPerms()}, tok == "goodtoken"
	})
	h := map[string]string{api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: "fe80::5%lan0", api.HeaderWebLocal: "[2001:db8::1]:443"}
	if code, _ := w.do(w.web, "GET", "/rest/system/user", h, nil); code != 200 {
		t.Fatalf("bearer: %d", code)
	}
	if gotSrc.Zone() != "lan0" || gotLocal != "[2001:db8::1]:443" {
		t.Errorf("the core's check got source %v and local %q", gotSrc, gotLocal)
	}
	for _, e := range w.Audit() {
		if strings.Contains(e.Source, "%") {
			t.Errorf("a zone reached the audit source: %s", e.Source)
		}
	}
}
