//go:build linux

package api_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/testenv"
)

// A fake CLI for the terminal to run: it says who it is, and answers what is typed.
const fakeTerminalScript = `#!/bin/sh
echo "ID=$FLINTWALL_SESSION U=$(id -u) G=$(id -G) H=$HOME C=$FLINTWALL_CANDIDATE"
while read l; do
  case "$l" in
    size) stty size ;;
    quit) exit 3 ;;
  esac
done
`

// termSock is a web socket box whose terminal runs the fake program as the user's account. It needs root, as the
// terminal sets the program's uid.
func newTermSock(t *testing.T, bearer ...func(string, netip.Addr, string) (commit.Actor, bool)) *webSock {
	t.Helper()
	testenv.NeedRoot(t, "a terminal runs as the user's own uid, which needs root")
	dir, err := os.MkdirTemp("", "fwterm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	prog := filepath.Join(dir, "cli")
	if err := os.WriteFile(prog, []byte(fakeTerminalScript), 0o755); err != nil {
		t.Fatal(err)
	}
	homes := filepath.Join(t.TempDir(), "homes")
	var b func(string, netip.Addr, string) (commit.Actor, bool)
	if len(bearer) > 0 {
		b = bearer[0]
	}
	w := newWebSockTuned(t, b, func(o *commit.Options) { o.ShellHomeBase = homes })
	w.Engine.SetTerminal(prog, 0)
	// Each terminal ends in the background once its socket closes (a test's own cleanups close them), and
	// it writes the box's state and audit as it goes: the box's directory is removed only after every
	// terminal that started has written its end. Cleanups run last first, so this runs before that removal.
	t.Cleanup(func() {
		count := func(event string) int {
			n := 0
			for _, e := range w.Audit() {
				if e.Event == event {
					n++
				}
			}
			return n
		}
		for deadline := time.Now().Add(10 * time.Second); count("terminal.end") < count("terminal.start"); {
			if time.Now().After(deadline) {
				t.Errorf("%d terminals started and %d ended within 10 s of the test's end", count("terminal.start"), count("terminal.end"))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return w
}

var tframe = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) { return v.(frame).data, v.(frame).typ, nil },
	Unmarshal: func(data []byte, pt byte, v any) error {
		*(v.(*frame)) = frame{typ: pt, data: data}
		return nil
	},
}

type frame struct {
	typ  byte
	data []byte
}

// dial opens the terminal's WebSocket through the web socket handler, as the web process passes it.
func dialTerminal(t *testing.T, w *webSock, tok, query string) *websocket.Conn {
	t.Helper()
	ts := httptest.NewServer(w.web)
	t.Cleanup(ts.Close)
	cfg, err := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/rest/terminal?"+query, ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header.Set(api.HeaderWebToken, tok)
	cfg.Header.Set(api.HeaderWebSource, "192.0.2.10")
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { ws.Close() })
	return ws
}

// readUntil reads output frames until they hold want, or fails after a few seconds.
func readUntil(t *testing.T, ws *websocket.Conn, want string) string {
	t.Helper()
	var got strings.Builder
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ws.SetReadDeadline(time.Now().Add(time.Until(deadline)))
		var f frame
		if err := tframe.Receive(ws, &f); err != nil {
			t.Fatalf("waiting for %q, read: %v (so far %q)", want, err, got.String())
		}
		if f.typ == websocket.TextFrame {
			got.WriteString("<text:" + string(f.data) + ">")
		} else {
			got.Write(f.data)
		}
		if strings.Contains(got.String(), want) {
			return got.String()
		}
	}
	t.Fatalf("no %q in %q", want, got.String())
	return ""
}

func send(t *testing.T, ws *websocket.Conn, typ byte, data string) {
	t.Helper()
	if err := tframe.Send(ws, frame{typ: typ, data: []byte(data)}); err != nil {
		t.Fatal(err)
	}
}

// The terminal relay: output is binary frames, keys go in as binary frames, a resize is a text frame and reaches the
// terminal, and the program's end is a last text frame with its exit code. The program is the user's own
// account, with no supplementary groups, and has the session id and candidate it was handed.
func TestTerminalRelay(t *testing.T) {
	w := newTermSock(t)
	tok, csrf := w.login("192.0.2.10")
	// The user's own candidate is handed to the program; someone else's is refused.
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: "192.0.2.10"}
	code, cand := w.do(w.web, "POST", "/rest/candidate", h, map[string]any{})
	if code != 201 {
		t.Fatalf("candidate: %d %v", code, cand)
	}
	ws := dialTerminal(t, w, tok, "rows=24&cols=80&term=xterm&candidate="+cand["id"].(string))
	out := readUntil(t, ws, " C="+cand["id"].(string))
	for _, want := range []string{"ID=", " G=2000 ", "U="} {
		if !strings.Contains(out, want) {
			t.Errorf("the program said %q, want %q in it", out, want)
		}
	}
	if strings.Contains(out, " U=0 ") {
		t.Errorf("the program runs as root: %q", out)
	}
	v, _ := w.Engine.WebSessionByToken(tok)
	var child string
	for _, part := range strings.Fields(out) {
		if id, ok := strings.CutPrefix(part, "ID="); ok {
			child = id
		}
	}
	info, ok := w.Engine.SessionInfo(child)
	if !ok || info.Via != "terminal" || info.Parent != v.ID || info.User != "alice" {
		t.Errorf("the terminal's session = %+v %v", info, ok)
	}
	send(t, ws, websocket.TextFrame, `{"type":"resize","rows":30,"cols":100}`)
	send(t, ws, websocket.BinaryFrame, "size\n")
	readUntil(t, ws, "30 100")
	// A resize that is not a number the terminal can take changes nothing, and the control is the next one.
	send(t, ws, websocket.TextFrame, `{"type":"resize","rows":0,"cols":5000}`)
	send(t, ws, websocket.TextFrame, `{"type":"resize","rows":10,"cols":40}`)
	send(t, ws, websocket.BinaryFrame, "size\n")
	readUntil(t, ws, "10 40")
	send(t, ws, websocket.BinaryFrame, "quit\n")
	got := readUntil(t, ws, `"type":"exit"`)
	if !strings.Contains(got, `"code":3`) {
		t.Errorf("exit frame: %q, want code 3", got)
	}
	var f frame
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := tframe.Receive(ws, &f); err == nil {
		t.Errorf("the connection stayed open after the exit frame: %q", f.data)
	}
	// Both ends are on the record, and the session is gone.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !w.HasAudit("terminal.end") {
		time.Sleep(50 * time.Millisecond)
	}
	if !w.HasAudit("terminal.start") || !w.HasAudit("terminal.end") {
		t.Error("terminal.start and terminal.end are not both in the audit log")
	}
	if _, ok := w.Engine.SessionInfo(child); ok {
		t.Error("the terminal's session outlived its program")
	}
}

// Another user's candidate is refused (control: the user's own is taken, in TestTerminalRelay); and only a web
// session gets a terminal: a token, a CLI session and a request with no session are 403 E-TERM-1.
func TestTerminalRefusals(t *testing.T) {
	w := newTermSock(t, bearerAlice)
	tok, csrf := w.login("192.0.2.10")
	upgrade := func(h map[string]string) (int, string) {
		r := httptest.NewRequest("GET", "http://core/rest/terminal?rows=24&cols=80", nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		for k, v := range h {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		if _, ok := h[api.HeaderWebToken]; ok || h[api.HeaderWebBearer] != "" {
			w.web.ServeHTTP(rec, r)
		} else {
			w.local.ServeHTTP(rec, r)
		}
		return rec.Code, rec.Body.String()
	}
	// A CLI session on the local socket.
	code, m := w.do(w.local, "POST", "/rest/session", map[string]string{api.HeaderVia: "cli"}, map[string]any{"via": "ssh", "source": "192.0.2.9"})
	if code != 201 {
		t.Fatalf("session: %d %v", code, m)
	}
	if code, body := upgrade(map[string]string{api.HeaderSession: m["id"].(string)}); code != 403 || !strings.Contains(body, "E-TERM-1") {
		t.Errorf("a CLI session: %d %s, want 403 E-TERM-1", code, body)
	}
	if code, body := upgrade(map[string]string{api.HeaderWebBearer: "goodtoken", api.HeaderWebSource: "192.0.2.10"}); code != 403 || !strings.Contains(body, "E-TERM-1") {
		t.Errorf("a token: %d %s, want 403 E-TERM-1", code, body)
	}
	if code, body := upgrade(nil); code != 403 || !strings.Contains(body, "E-TERM-1") {
		t.Errorf("no session: %d %s, want 403 E-TERM-1", code, body)
	}
	// Another user's candidate is refused, and a terminal with none is taken (the control).
	other, err := w.Engine.NewCandidate(testbox.Admin("root"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(w.web)
	defer ts.Close()
	dial := func(query string) error {
		cfg, err := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/rest/terminal?"+query, ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header.Set(api.HeaderWebToken, tok)
		cfg.Header.Set(api.HeaderCSRF, csrf)
		cfg.Header.Set(api.HeaderWebSource, "192.0.2.10")
		ws, err := websocket.DialConfig(cfg)
		if err == nil {
			ws.Close()
		}
		return err
	}
	if err := dial("candidate=" + other.ID); err == nil {
		t.Error("another user's candidate was handed to a terminal")
	}
	if err := dial("rows=24&cols=80"); err != nil {
		t.Errorf("a terminal with no candidate: %v", err)
	}
}

// The terminal's own CLI is accepted on the local socket by its session id from the program the core started and
// from no other process, and a safe-mode request from it is refused; the web session's own request for
// safe mode is the control.
func TestTerminalSessionOnLocalSocket(t *testing.T) {
	w := newTermSock(t)
	tok, csrf := w.login("192.0.2.10")
	ws := dialTerminal(t, w, tok, "rows=24&cols=80")
	out := readUntil(t, ws, "ID=")
	var child string
	for _, part := range strings.Fields(out) {
		if id, ok := strings.CutPrefix(part, "ID="); ok {
			child = id
		}
	}
	info, _ := w.Engine.SessionInfo(child)
	if info.PID == 0 {
		t.Fatalf("no pid on the terminal's session: %+v", info)
	}
	rootA := testbox.Admin("root")
	st, err := w.Engine.RowStatus(context.Background(), rootA, system.UserPath, "alice")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := st["uid"].(uint32)
	srv, err := api.New(w.Engine, func(r *http.Request) (commit.Actor, error) {
		pid, _ := strconv.Atoi(r.Header.Get("X-Test-PID"))
		return commit.Actor{User: "alice", Peer: true, UID: int(uid), PID: pid}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	local := srv.Handler()
	do := func(method, path string, pid int, body string) (int, string) {
		r := httptest.NewRequest(method, "http://core"+path, strings.NewReader(body))
		r.Header.Set("X-Test-PID", strconv.Itoa(pid))
		r.Header.Set(api.HeaderSession, child)
		rec := httptest.NewRecorder()
		local.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	if code, body := do("GET", "/rest/session", info.PID, ""); code != 200 || !regexp.MustCompile(`"via":\s*"terminal"`).MatchString(body) {
		t.Errorf("the terminal's own process: %d %s", code, body)
	}
	for _, pid := range []int{info.PID + 1, 1, 0} {
		if code, _ := do("GET", "/rest/session", pid, ""); code != 401 {
			t.Errorf("pid %d with the terminal's session id: %d, want 401", pid, code)
		}
	}
	if code, body := do("POST", "/rest/safe-mode", info.PID, `{"action":"on"}`); code != 403 || !strings.Contains(body, "E-TERM-2") {
		t.Errorf("safe mode from a terminal: %d %s, want 403 E-TERM-2", code, body)
	}
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: "192.0.2.10"}
	if code, body := w.do(w.web, "POST", "/rest/safe-mode", h, map[string]any{"action": "on"}); code == 403 && strings.Contains(fmt.Sprint(body), "E-TERM") {
		t.Errorf("the web session was refused safe mode as a terminal: %d %v", code, body)
	}
	// Ending the web session ends the program and closes the socket.
	w.Engine.WebLogout(tok)
	ws.SetReadDeadline(time.Now().Add(8 * time.Second))
	for {
		var f frame
		if err := tframe.Receive(ws, &f); err != nil {
			break
		}
	}
	if _, ok := w.Engine.SessionInfo(child); ok {
		t.Error("the terminal's session outlived its web session")
	}
}

// A terminal whose page stops answering is ended: the core pings the socket, and two pings with no pong
// kill the program, which is not left running under the user's account until the web session ends. A page that
// answers every ping keeps its terminal for the same time (the control). The pong is not typing.
func TestTerminalEndsWhenThePathGoesQuiet(t *testing.T) {
	api.SetTerminalPingForTest(150 * time.Millisecond)
	t.Cleanup(func() { api.SetTerminalPingForTest(10 * time.Second) })
	w := newTermSock(t)
	tok, _ := w.login("192.0.2.10")
	// The control: this page answers.
	live := dialTerminal(t, w, tok, "rows=24&cols=80")
	readUntil(t, live, "ID=")
	liveDone := make(chan bool, 1)
	go func() {
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			live.SetReadDeadline(deadline)
			var f frame
			if err := tframe.Receive(live, &f); err != nil {
				liveDone <- time.Now().Before(deadline.Add(-200 * time.Millisecond)) // ended early
				return
			}
			if f.typ == websocket.TextFrame && strings.Contains(string(f.data), `"ping"`) {
				send(t, live, websocket.TextFrame, `{"type":"pong"}`)
			}
			if f.typ == websocket.TextFrame && strings.Contains(string(f.data), `"exit"`) {
				liveDone <- true
				return
			}
		}
		liveDone <- false
	}()
	// This page reads and never answers.
	quiet := dialTerminal(t, w, tok, "rows=24&cols=80")
	start := time.Now()
	got := readUntil(t, quiet, `"type":"exit"`)
	if time.Since(start) > 3*time.Second || !strings.Contains(got, `"type":"ping"`) {
		t.Errorf("the quiet terminal ended after %v with %q", time.Since(start), got)
	}
	if ended := <-liveDone; ended {
		t.Error("the terminal of a page that answered its pings was ended")
	}
}

// A request that is not a complete WebSocket upgrade starts no program and writes no audit entry.
func TestTerminalHandshakeIsCheckedBeforeTheProgramStarts(t *testing.T) {
	w := newTermSock(t)
	tok, csrf := w.login("192.0.2.10")
	ts := httptest.NewServer(w.web) // a real server, so a request that got past the check can hijack its connection
	defer ts.Close()
	for name, drop := range map[string]string{"no key": "Sec-WebSocket-Key", "no version": "Sec-WebSocket-Version"} {
		req, err := http.NewRequest("GET", ts.URL+"/rest/terminal?rows=24&cols=80", nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
			"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: "192.0.2.10"} {
			req.Header.Set(k, v)
		}
		req.Header.Del(drop)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 400 || !strings.Contains(string(body), "E-TERM-1") {
			t.Errorf("%s: the request was answered %d, want 400 E-TERM-1 before any program starts", name, res.StatusCode)
		}
	}
	if w.HasAudit("terminal.start") {
		t.Error("a terminal was started and audited for a request that was not an upgrade")
	}
	// The control: a complete one starts.
	ws := dialTerminal(t, w, tok, "rows=24&cols=80")
	readUntil(t, ws, "ID=")
	if !w.HasAudit("terminal.start") {
		t.Error("control: a complete upgrade was not audited as started")
	}
}
