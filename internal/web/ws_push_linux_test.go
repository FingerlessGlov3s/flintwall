//go:build linux

package web_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/web"
)

// The status push through the real web process and its TLS, to the real core, over IPv4 and IPv6 loopback (A-4730
// to A-4739): two sessions of one user, one on each family, subscribe to the same live read; the core computes it
// once a pass for both (control: the passes are counted, and a read for each session would be twice as many); both
// are sent the whole answer, then a committed change as a patch; a subscription of a personal object is refused.
func TestStatusPushThroughTheWebProcess(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService)}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Restart()
	root := testbox.Admin("root")
	const pw = "Pw-push-0123456789ab"
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}})
	b.Add(root, c, "/test/link", testbox.F{"name": "ether1"})
	b.MustApply(root, c)
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fw")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "w")
	wl, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go api.Serve(ctx, wl, srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }}))
	dir := t.TempDir()
	writeCert(t, dir)
	set := web.Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2", LoginRate: 50, BoxName: "fw", Port: 8443}
	data, _ := json.Marshal(set)
	os.WriteFile(filepath.Join(dir, web.SettingsFile), data, 0o600)
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := map[int]net.Listener{1: l4}
	specs := []web.ListenerSpec{{FD: 1, Addr: "127.0.0.1", Port: 1, Kind: "https"}}
	addrs := map[string]string{"IPv4": l4.Addr().String()}
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		socks[2] = l6
		specs = append(specs, web.ListenerSpec{FD: 2, Addr: "::1", Port: 1, Kind: "https"})
		addrs["IPv6"] = l6.Addr().String()
	} else {
		// Said, not passed over: the lab's run of this test (a net VM) has both.
		t.Log("NOTE: no IPv6 loopback here: this run covers IPv4 only")
	}
	if _, err := web.Run(ctx, web.RunConfig{Listeners: specs, Dir: dir, Core: web.UnixCore(sock), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(s web.ListenerSpec) (net.Listener, error) { return socks[s.FD], nil }, ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}
	dial := func(addr string) *websocket.Conn {
		t.Helper()
		cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}}
		req, _ := http.NewRequest("POST", "https://fw.example.net/login", strings.NewReader("name=alice&password="+url.QueryEscape(pw)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		cookie := ""
		for _, ck := range resp.Cookies() {
			if ck.Name == web.CookieName {
				cookie = ck.Value
			}
		}
		if cookie == "" {
			t.Fatalf("no cookie: %d", resp.StatusCode)
		}
		cn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "fw.example.net", NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg := &websocket.Config{Location: &url.URL{Scheme: "wss", Host: "fw.example.net", Path: "/rest/events"},
			Origin: &url.URL{Scheme: "https", Host: "fw.example.net"}, Version: 13, Header: http.Header{"Cookie": {web.CookieName + "=" + cookie}}}
		ws, err := websocket.NewClient(cfg, cn)
		if err != nil {
			t.Fatalf("websocket: %v", err)
		}
		t.Cleanup(func() { ws.Close() })
		return ws
	}
	read := func(ws *websocket.Conn, match func(map[string]any) bool) map[string]any {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			ws.SetReadDeadline(deadline)
			var s string
			if err := websocket.Message.Receive(ws, &s); err != nil {
				t.Fatalf("receive: %v", err)
			}
			var m map[string]any
			json.Unmarshal([]byte(s), &m)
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
	conns := map[string]*websocket.Conn{}
	for fam, addr := range addrs {
		conns[fam] = dial(addr)
	}
	if len(conns) == 1 {
		// Two sessions all the same: the second on the one family there is.
		conns["IPv4 (second session)"] = dial(addrs["IPv4"])
	}
	sub := `{"type":"subscribe","subs":[{"id":"s","path":"/test/link","query":"view=status","every":1},{"id":"me","path":"/system/user/ui-state"}]}`
	for name, ws := range conns {
		if h := read(ws, func(m map[string]any) bool { return m["type"] == "hello" }); !strings.Contains(mustJSON(h["push"]), "status") {
			t.Fatalf("%s: the hello offers no push: %v", name, h)
		}
	}
	reg := b.Engine.EventHub().Push()
	before := reg.Computes.Load()
	start := time.Now()
	for _, ws := range conns {
		websocket.Message.Send(ws, sub)
	}
	for name, ws := range conns {
		got := map[string]map[string]any{}
		for len(got) < 2 {
			m := read(ws, func(m map[string]any) bool { return m["type"] == "status" })
			got[m["id"].(string)] = m
		}
		if got["s"]["full"] == nil || !strings.Contains(mustJSON(got["s"]["full"]), `"running":true`) {
			t.Errorf("%s: want the links' status whole, with ether1 running: %v", name, got["s"])
		}
		if got["me"]["ended"] != true || !strings.Contains(mustJSON(got["me"]), "E-EVENTS-4") {
			t.Errorf("%s: a personal object pushed: %v", name, got["me"])
		}
	}
	time.Sleep(3 * time.Second)
	passes := int64(time.Since(start)/time.Second) + 2
	if n := reg.Computes.Load() - before; n < 2 || n > passes {
		t.Errorf("%d computations in %v for two sessions' one read: want one a pass, at most %d (two sessions would be about twice that)", n, time.Since(start).Round(time.Second), passes)
	}
	if w, _, s := reg.Stats(); w != 1 || s != 2 {
		t.Errorf("the registry holds %d watchers for %d subscriptions, want 1 for 2", w, s)
	}
	c = b.Candidate(root)
	b.Add(root, c, "/test/link", testbox.F{"name": "ether7"})
	b.MustApply(root, c)
	for name, ws := range conns {
		p := read(ws, func(m map[string]any) bool { return m["type"] == "status" && m["id"] == "s" })
		if p["patch"] == nil || len(p["patch"].(map[string]any)["rows"].(map[string]any)["put"].([]any)) != 1 {
			t.Errorf("%s: the new link: want a patch putting one row: %v", name, p)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
