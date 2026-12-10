package api_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The status push over a real WebSocket, through the API's web handler as the web process reaches it, for a web
// session whose source is IPv4 and then IPv6 (A-4730 to A-4739). The reads are the REST reads themselves, so the
// rights are the API's: bob, whose group reads /test/link and /test/tunnel only, is pushed the links and refused the
// policies with the read's own 403, while alice (every path) is pushed the policies (the control); a path that is
// not a read is refused before anything is computed; a committed change reaches bob as a patch within a few
// seconds; and a commit that takes /test/link from his group ends his subscription with the read's 403, while
// alice's goes on.
func TestPushOverTheEventSocket(t *testing.T) {
	for _, src := range []string{"192.0.2.40", "2001:db8::40"} {
		t.Run(src, func(t *testing.T) {
			w := newWebSock(t, nil)
			ts := httptest.NewServer(w.web)
			t.Cleanup(ts.Close)
			root := testbox.Admin("root")
			c := w.Candidate(root)
			gid := w.Add(root, c, system.GroupPath, testbox.F{"name": "ruled", "path-rules": strList("/test/link:read,write", "/test/tunnel:read"),
				"permissions": strList("commit"), "login-channels": strList("web")})
			w.Add(root, c, system.UserPath, testbox.F{"name": "bob", "group": "ruled", "password": w.pw, "allowed-address": strList("192.0.2.0/24", "2001:db8::/32")})
			w.Add(root, c, "/test/link", testbox.F{"name": "lan7"})
			w.MustApply(root, c)
			dial := func(user string) *websocket.Conn {
				t.Helper()
				code, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": user, "password": w.pw, "source": src, "local": "192.0.2.1:443"})
				if code != 200 {
					t.Fatalf("login %s: %d %v", user, code, m)
				}
				cfg, err := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/rest/events", ts.URL)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Header.Set(api.HeaderWebToken, m["token"].(string))
				cfg.Header.Set(api.HeaderCSRF, m["csrf"].(string))
				cfg.Header.Set(api.HeaderWebSource, src)
				ws, err := websocket.DialConfig(cfg)
				if err != nil {
					t.Fatalf("socket for %s: %v", user, err)
				}
				t.Cleanup(func() { ws.Close() })
				hello := recvPush(t, ws, func(m map[string]any) bool { return m["type"] == "hello" })
				if caps, _ := hello["push"].([]any); len(caps) == 0 || caps[0] != "status" {
					t.Fatalf("the hello does not offer the push: %v", hello)
				}
				return ws
			}
			bob, alice := dial("bob"), dial("alice")
			send := func(ws *websocket.Conn, v any) {
				b, _ := json.Marshal(v)
				if err := websocket.Message.Send(ws, string(b)); err != nil {
					t.Fatal(err)
				}
			}
			sub := func(id, path string) map[string]any { return map[string]any{"id": id, "path": path, "every": 1} }
			send(bob, map[string]any{"type": "subscribe", "subs": []any{sub("l", "/test/link"), sub("p", "/test/policy"), sub("x", "/test/link/lan7/action/flap")}})
			send(alice, map[string]any{"type": "subscribe", "subs": []any{sub("p", "/test/policy"), sub("l", "/test/link")}})
			got := map[string]map[string]any{}
			for len(got) < 3 {
				m := recvPush(t, bob, func(m map[string]any) bool { return m["type"] == "status" })
				got[m["id"].(string)] = m
			}
			if l := got["l"]; l["full"] == nil || !strings.Contains(mustMarshal(l["full"]), `"lan7"`) {
				t.Errorf("bob's links: want the whole list with lan7: %v", l)
			}
			if p := got["p"]; p["ended"] != true || !strings.Contains(mustMarshal(p), `"status":403`) || !strings.Contains(mustMarshal(p), "E-PERM") {
				t.Errorf("bob's policies: want the read's 403, ended: %v", p)
			}
			if x := got["x"]; x["ended"] != true || !strings.Contains(mustMarshal(x), "E-EVENTS-4") {
				t.Errorf("an action as a live read: want it refused: %v", x)
			}
			ag := map[string]map[string]any{}
			for len(ag) < 2 {
				m := recvPush(t, alice, func(m map[string]any) bool { return m["type"] == "status" })
				ag[m["id"].(string)] = m
			}
			if ag["p"]["full"] == nil || ag["l"]["full"] == nil {
				t.Errorf("control: alice is pushed the policies and the links: %v", ag)
			}

			// A change reaches bob as a patch.
			c = w.Candidate(root)
			w.Add(root, c, "/test/link", testbox.F{"name": "lan9"})
			w.MustApply(root, c)
			start := time.Now()
			p := recvPush(t, bob, func(m map[string]any) bool { return m["type"] == "status" && m["id"] == "l" })
			if p["patch"] == nil || !strings.Contains(mustMarshal(p["patch"]), `"lan9"`) || strings.Contains(mustMarshal(p["patch"]), `"lan7"`) {
				t.Errorf("the new link: want a patch with lan9 only: %v", p)
			}
			if p["n"].(float64) != 2 {
				t.Errorf("the patch's number: %v, want 2", p["n"])
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("the change took %v to arrive", d)
			}

			// His group loses /test/link: his subscription ends with the read's refusal; alice's goes on.
			c = w.Candidate(root)
			w.Set(root, c, system.GroupPath, gid, testbox.F{"path-rules": strList("/test/tunnel:read,write")})
			w.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1"} })
			c = w.Candidate(root)
			w.Add(root, c, "/test/link", testbox.F{"name": "lan10"})
			w.MustApply(root, c)
			e := recvPush(t, bob, func(m map[string]any) bool { return m["type"] == "status" && m["id"] == "l" })
			if e["ended"] != true || !strings.Contains(mustMarshal(e), `"status":403`) || strings.Contains(mustMarshal(e), "lan10") {
				t.Errorf("after his group lost the path: want the 403 and nothing of lan10: %v", e)
			}
			for {
				m := recvPush(t, alice, func(m map[string]any) bool { return m["type"] == "status" && m["id"] == "l" })
				if strings.Contains(mustMarshal(m), "lan10") {
					break
				}
			}
		})
	}
}

func mustMarshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// recvPush reads frames until one matches, answering pings, for up to 6 s.
func recvPush(t *testing.T, ws *websocket.Conn, match func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		ws.SetReadDeadline(deadline)
		var s string
		if err := websocket.Message.Receive(ws, &s); err != nil {
			t.Fatalf("receive: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("a frame that is not JSON: %q", s)
		}
		if m["type"] == "ping" {
			websocket.Message.Send(ws, `{"type":"pong"}`)
		}
		if match(m) {
			return m
		}
	}
	t.Fatal("no matching frame")
	return nil
}
