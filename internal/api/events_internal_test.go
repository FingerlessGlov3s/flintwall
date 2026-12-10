package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

type evBox struct {
	*testbox.Box
	ts *httptest.Server
}

func newEvBox(t *testing.T) *evBox {
	t.Helper()
	b := testbox.New(t)
	srv, err := New(b.Engine, func(r *http.Request) (commit.Actor, error) {
		a := commit.Actor{User: "alice", Via: "web", Perms: commit.AllPerms()}
		if r.Header.Get("X-T-Token") != "" {
			a.Token = "tok"
		}
		return a, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &evBox{Box: b, ts: ts}
}

func (e *evBox) dial(t *testing.T, a commit.Actor, hdr map[string]string) (*websocket.Conn, error) {
	t.Helper()
	cfg, err := websocket.NewConfig("ws"+strings.TrimPrefix(e.ts.URL, "http")+"/rest/events", e.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header.Set(HeaderSession, a.Session)
	for k, v := range hdr {
		cfg.Header.Set(k, v)
	}
	return websocket.DialConfig(cfg)
}

// upgradeStatus is the HTTP status an upgrade request gets, which Dial does not give.
func (e *evBox) upgradeStatus(t *testing.T, a commit.Actor, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/rest/events", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Origin", e.ts.URL)
	req.Header.Set(HeaderSession, a.Session)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func recv(t *testing.T, ws *websocket.Conn) map[string]any {
	t.Helper()
	ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	var s string
	if err := websocket.Message.Receive(ws, &s); err != nil {
		t.Fatalf("receive: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func recvType(t *testing.T, ws *websocket.Conn, typ string) map[string]any {
	t.Helper()
	for i := 0; i < 50; i++ {
		if m := recv(t, ws); m["type"] == typ {
			return m
		}
	}
	t.Fatalf("no %s", typ)
	return nil
}

func TestEventSocketHelloThenAlarmThenResume(t *testing.T) {
	e := newEvBox(t)
	a := e.Session("alice")
	ws, err := e.dial(t, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	hello := recv(t, ws)
	if hello["type"] != "hello" || hello["instance"] == "" || hello["schema-version"] == nil {
		t.Fatalf("the first message: %v", hello)
	}
	e.Engine.RaiseAlarm("commit-log", "test")
	al := recvType(t, ws, "alarm")
	if al["op"] != "raised" || al["seq"] == nil {
		t.Errorf("%v", al)
	}
	seq := int64(al["seq"].(float64))
	ws.Close()

	e.Engine.Publish("custom.thing", "later")
	time.Sleep(100 * time.Millisecond)
	ws2, err := e.dial(t, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close()
	h2 := recv(t, ws2)
	if h2["instance"] != hello["instance"] {
		t.Error("the instance changed without a restart")
	}
	websocket.Message.Send(ws2, `{"type":"resume","instance":"`+h2["instance"].(string)+`","after":`+json.Number(itoa(seq)).String()+`}`)
	ev := recvType(t, ws2, "event")
	if ev["detail"] != "later" {
		t.Errorf("%v", ev)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestEventSocketRefusesATokenAndTheFifthSocket(t *testing.T) {
	e := newEvBox(t)
	a := e.Session("alice")
	if got := e.upgradeStatus(t, a, map[string]string{"X-T-Token": "1"}); got != 403 {
		t.Errorf("a token's upgrade: %d", got)
	}
	var open []*websocket.Conn
	for i := 0; i < commit.MaxSocketsPerSession; i++ {
		ws, err := e.dial(t, a, nil)
		if err != nil {
			t.Fatalf("socket %d: %v", i, err)
		}
		recv(t, ws)
		open = append(open, ws)
	}
	if got := e.upgradeStatus(t, a, nil); got != 429 {
		t.Errorf("the fifth socket: %d", got)
	}
	// Control: another session of the same user is let in.
	if ws, err := e.dial(t, e.Session("alice"), nil); err != nil {
		t.Errorf("another session: %v", err)
	} else {
		ws.Close()
	}
	for _, ws := range open {
		ws.Close()
	}
}

// A path that dies without a reset: the socket stops answering its pings, the attachment goes, and the
// guard's grace starts. With a pong the socket stays (the control).
func TestEventSocketWithNoPongReleasesTheGuard(t *testing.T) {
	old := eventPing
	eventPing = 40 * time.Millisecond
	defer func() { eventPing = old }()
	e := newEvBox(t)
	a := e.Session("alice")
	e.Base(a)
	if _, err := e.Engine.SafeModeOn(t.Context(), a, commit.SafeModeOptions{}); err != nil {
		t.Fatal(err)
	}
	ws, err := e.dial(t, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	recv(t, ws)
	// Answering: still there after many pings.
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		ws.SetReadDeadline(time.Now().Add(time.Second))
		var s string
		if websocket.Message.Receive(ws, &s) != nil {
			t.Fatal("the socket closed although it answered its pings")
		}
		if strings.Contains(s, `"ping"`) {
			websocket.Message.Send(ws, `{"type":"pong"}`)
		}
	}
	e.Clock.Advance(time.Hour)
	e.Engine.Tick(t.Context())
	if e.Engine.SafeModeStatus() == nil {
		t.Fatal("an answering socket should hold the guard")
	}
	// Silent now: the server closes it within a few pings.
	ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		var s string
		if err := websocket.Message.Receive(ws, &s); err != nil {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	e.Clock.Advance(time.Hour)
	e.Engine.Tick(t.Context())
	if e.Engine.SafeModeStatus() != nil {
		t.Fatal("a socket that stopped answering still held the guard")
	}
}

var _ = schema.Version
