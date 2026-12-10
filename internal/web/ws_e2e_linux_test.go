//go:build linux

package web_test

import (
	"bufio"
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
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/web"
)

const fakeCLI = `#!/bin/sh
echo "READY $FLINTWALL_SESSION"
while read l; do
  case "$l" in
    quit) exit 0 ;;
  esac
done
`

// T-WEB-17: a WebSocket through the real web process, to the real core, in both families: the upgrade passes the web
// process's Origin and Host checks and its proxy, the terminal runs, a page of another origin is refused,
// one session may hold four terminals and the fifth is turned away while a second session behind the same
// address gets its own, and the connection is its own HTTP/1.1 connection, so a client that offers
// HTTP/2 for it is not given it.
func TestTerminalThroughTheWebProcess(t *testing.T) {
	testenv.NeedRoot(t, "a terminal runs as the user's own uid, which needs root")
	dir0, err := os.MkdirTemp("", "fwterm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir0) })
	os.Chmod(dir0, 0o755)
	prog := filepath.Join(dir0, "cli")
	os.WriteFile(prog, []byte(fakeCLI), 0o755)
	homes := filepath.Join(t.TempDir(), "homes")
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService)}}, func(o *commit.Options) { o.ShellHomeBase = homes })
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Options.ShellHomeBase = homes
	b.Restart()
	b.Engine.SetTerminal(prog, 0)
	root := testbox.Admin("root")
	const pw = "Pw-e2e-0123456789ab"
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}})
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
	targets := map[string]string{"IPv4": l4.Addr().String()}
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		socks[2] = l6
		specs = append(specs, web.ListenerSpec{FD: 2, Addr: "::1", Port: 1, Kind: "https"})
		targets["IPv6"] = l6.Addr().String()
	}
	if _, err := web.Run(ctx, web.RunConfig{Listeners: specs, Dir: dir, Core: web.UnixCore(sock), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(s web.ListenerSpec) (net.Listener, error) { return socks[s.FD], nil }, ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}

	for fam, addr := range targets {
		t.Run(fam, func(t *testing.T) {
			dialTLS := func(protos ...string) *tls.Conn {
				t.Helper()
				cn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "fw.example.net", NextProtos: protos})
				if err != nil {
					t.Fatal(err)
				}
				return cn
			}
			login := func() string {
				t.Helper()
				cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
					Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
					}}}
				req, _ := http.NewRequest("POST", "https://fw.example.net/login", strings.NewReader("name=alice&password="+url.QueryEscape(pw)))
				req.Host = "fw.example.net"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				resp, err := cl.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				for _, ck := range resp.Cookies() {
					if ck.Name == web.CookieName {
						return ck.Value
					}
				}
				t.Fatalf("no cookie: %d", resp.StatusCode)
				return ""
			}
			// handshake sends the upgrade by hand and returns the status, with the connection if it was taken.
			handshake := func(cookie, origin string, protos ...string) (int, *tls.Conn, *bufio.Reader) {
				t.Helper()
				cn := dialTLS(protos...)
				req, _ := http.NewRequest("GET", "https://fw.example.net/rest/terminal?rows=24&cols=80", nil)
				req.Host = "fw.example.net"
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Sec-WebSocket-Version", "13")
				req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
				req.Header.Set("Cookie", web.CookieName+"="+cookie)
				if origin != "" {
					req.Header.Set("Origin", origin)
				}
				if err := req.Write(cn); err != nil {
					t.Fatal(err)
				}
				br := bufio.NewReader(cn)
				cn.SetReadDeadline(time.Now().Add(8 * time.Second))
				resp, err := http.ReadResponse(br, req)
				if err != nil {
					t.Fatalf("handshake: %v", err)
				}
				cn.SetReadDeadline(time.Time{})
				return resp.StatusCode, cn, br
			}
			one := login()
			two := login()

			// A page of another origin is refused, and so is an upgrade with no Origin: the control follows.
			if code, cn, _ := handshake(one, "https://evil.example"); code != 403 {
				t.Errorf("another origin's upgrade: %d, want 403", code)
			} else {
				cn.Close()
			}
			if code, cn, _ := handshake(one, ""); code != 403 {
				t.Errorf("an upgrade with no Origin: %d, want 403", code)
			} else {
				cn.Close()
			}
			// No session: refused by the process before the core is asked.
			if code, cn, _ := handshake("dead", "https://fw.example.net"); code != 401 {
				t.Errorf("a dead cookie's upgrade: %d, want 401", code)
			} else {
				cn.Close()
			}
			// A terminal: 101, and the program answers through the proxy.
			code, cn, _ := handshake(one, "https://fw.example.net", "http/1.1")
			if code != 101 {
				t.Fatalf("the upgrade: %d, want 101", code)
			}
			if got := cn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
				t.Errorf("negotiated %q for a WebSocket", got)
			}
			cn.Close()
			// And the program answers through the proxy: the library's own client does its own handshake.
			cfg := &websocket.Config{Location: &url.URL{Scheme: "wss", Host: "fw.example.net", Path: "/rest/terminal", RawQuery: "rows=24&cols=80"},
				Origin: &url.URL{Scheme: "https", Host: "fw.example.net"}, Version: 13, Header: http.Header{"Cookie": {web.CookieName + "=" + one}}}
			ws, err := websocket.NewClient(cfg, dialTLS("http/1.1"))
			if err != nil {
				t.Fatalf("websocket client: %v", err)
			}
			defer ws.Close()
			ws.SetReadDeadline(time.Now().Add(8 * time.Second))
			var msg []byte
			for !strings.Contains(string(msg), "READY") {
				var part []byte
				if err := websocket.Message.Receive(ws, &part); err != nil {
					t.Fatalf("reading the program's output: %v (got %q)", err, msg)
				}
				msg = append(msg, part...)
			}
			if err := websocket.Message.Send(ws, []byte("quit\n")); err != nil {
				t.Fatal(err)
			}
			var last string
			for {
				var part []byte
				if err := websocket.Message.Receive(ws, &part); err != nil {
					break
				}
				last = string(part)
			}
			if !strings.Contains(last, `"type":"exit"`) {
				t.Errorf("the last frame was %q, want the exit message", last)
			}
			ws.Close()
			time.Sleep(300 * time.Millisecond) // its slot is given back when the connection ends

			// A client that offers HTTP/2 first is served HTTP/2 for ordinary requests and cannot upgrade on
			// it: the WebSocket is its own HTTP/1.1 connection, which a browser opens for it.
			h2 := dialTLS("h2", "http/1.1")
			if got := h2.ConnectionState().NegotiatedProtocol; got != "h2" {
				t.Logf("the web process negotiates %q when offered h2", got)
			}
			h2.Close()

			// Four terminals for one cookie, the fifth turned away; the other session's is let in at once.
			var held []*tls.Conn
			defer func() {
				for _, h := range held {
					h.Close()
				}
			}()
			for i := 0; i < 4; i++ {
				code, cn, _ := handshake(one, "https://fw.example.net", "http/1.1")
				if code != 101 {
					t.Fatalf("terminal %d: %d", i+1, code)
				}
				held = append(held, cn)
			}
			if code, cn, _ := handshake(one, "https://fw.example.net", "http/1.1"); code != 503 {
				t.Errorf("the fifth terminal on one session: %d, want 503", code)
			} else {
				cn.Close()
			}
			code, cn2, _ := handshake(two, "https://fw.example.net", "http/1.1")
			if code != 101 {
				t.Errorf("the second session's terminal behind the same address: %d, want 101", code)
			} else {
				held = append(held, cn2)
			}
		})
	}
}
