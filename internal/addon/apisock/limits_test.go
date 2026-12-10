package apisock

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	sdk "flintwall.org/flintwall/sdk/addon"
)

// S-4: a secret read and a set-ports spend from the addon's write bucket, its log lines from a
// bucket of their own, and each is refused with 429 when it's spent; the controls are the calls
// within the burst, and a secret read once the clock has moved on.
func TestAddonCallsAreRated(t *testing.T) {
	cl, _, b, s, _ := setupWith(t, keys, 3000, func(b *testbox.Box, a commit.Actor, c string) {
		b.Set(a, c, system.AddonPath, "keys", map[string]any{"write-rate": 1, "write-burst": 2})
		b.Add(a, c, "/addon/keys/tunnel", map[string]any{"name": "t0", "interface": "tun0"})
	})
	var logged bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, cfg := b.Engine.Running()
	tun0 := ""
	for _, r := range cfg.Rows("/test/tunnel") {
		if r.Get("name").Str() == "tun0" {
			tun0 = r.ID
		}
	}
	u := secretURL("/test/tunnel", tun0, "peer-key")
	for i := 0; i < 2; i++ {
		if code, body := do(t, cl, http.MethodGet, u, ""); code != http.StatusForbidden {
			t.Fatalf("read %d within the burst: %d %s", i, code, body) // nothing written yet: no secret, but not rated
		}
	}
	if code, _ := do(t, cl, http.MethodGet, u, ""); code != http.StatusTooManyRequests {
		t.Fatalf("a third read at once: %d", code)
	}
	if b.Engine.AddonWritesRefused("keys") == 0 {
		t.Fatal("the refusal wasn't counted")
	}
	b.Clock.Advance(2 * time.Second)
	if code, _ := do(t, cl, http.MethodGet, u, ""); code != http.StatusForbidden {
		t.Fatalf("the control, after the bucket refilled: %d", code)
	}

	n := 0
	for ; n < 1000; n++ {
		code, _ := do(t, cl, http.MethodPost, "/addon/log", `{"level":"error","message":"x"}`)
		if code == http.StatusTooManyRequests {
			break
		}
		if code != http.StatusNoContent {
			t.Fatalf("log %d: %d", n, code)
		}
	}
	if n == 0 || n >= 1000 {
		t.Fatalf("%d log lines before a refusal", n)
	}
	// S-10: an addon's error is logged as a warning, not as the box's error.
	if strings.Contains(logged.String(), "level=ERROR") || !strings.Contains(logged.String(), "level=WARN") {
		t.Fatalf("the addon's error was logged as:\n%.300s", logged.String())
	}
}

// S-4: at most maxConns connections at once; another is served once one closes (the control).
func TestAddonConnectionsAreCapped(t *testing.T) {
	_, _, _, _, p := setupWith(t, keys, 3000, func(b *testbox.Box, a commit.Actor, c string) {})
	var held []net.Conn
	for i := 0; i < maxConns; i++ {
		c, err := net.Dial("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	// Each held connection is accepted; wait until the server has taken them all.
	time.Sleep(200 * time.Millisecond)
	ready := func(timeout time.Duration) int {
		cl := &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", p)
		}}}
		code, _ := do(t, cl, http.MethodPost, "/addon/ready", "")
		return code
	}
	if code := ready(500 * time.Millisecond); code != 0 {
		t.Fatalf("a connection past %d was served: %d", maxConns, code)
	}
	held[0].Close()
	if code := ready(5 * time.Second); code != http.StatusNoContent {
		t.Fatalf("the control, once one closed: %d", code)
	}
	for _, c := range held[1:] {
		c.Close()
	}
}

// S-4: a frame larger than maxFrame closes the event connection, and a validate reply's problems
// are held to maxProblems, each message to 1024 bytes; the controls are a small frame and the
// reply's first problems, which arrive.
func TestEventConnectionLimits(t *testing.T) {
	_, _, _, s, p := setupWith(t, dd, 3000, func(b *testbox.Box, a commit.Actor, c string) {})
	big := strings.Repeat("m", 4000)
	h := sdk.Handler{Validate: func(context.Context, sdk.ValidateRequest) []sdk.ValidateProblem {
		out := make([]sdk.ValidateProblem, 200) // within maxFrame
		for i := range out {
			out[i] = sdk.ValidateProblem{Message: big}
		}
		return out
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sdk.Dial(p).Watch(ctx, nil, h)
	var probs []events.Problem
	var err error
	eventually(t, "a validate answered", func() bool {
		probs, err = s.Validate(ctx, "dd", 5*time.Second, events.ValidateArgs{})
		return err == nil
	})
	if len(probs) != maxProblems || len(probs[0].Message) != 1024 || !strings.HasPrefix(big, probs[0].Message) {
		t.Fatalf("%d problems, the first %d bytes", len(probs), len(probs[0].Message))
	}

	raw := func(payload int) error {
		conn, err := net.Dial("unix", p)
		if err != nil {
			return err
		}
		defer conn.Close()
		cfg, _ := websocket.NewConfig("ws://addon/addon/events", "http://addon")
		ws, err := websocket.NewClient(cfg, conn)
		if err != nil {
			return err
		}
		msg := `{"type":"resync","error":"` + strings.Repeat("x", payload) + `"}`
		if err := websocket.Message.Send(ws, msg); err != nil {
			return err
		}
		// An unknown type is answered; a resync isn't, so ask with one that is.
		if err := websocket.Message.Send(ws, `{"type":"what"}`); err != nil {
			return err
		}
		ws.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			var m events.Message
			if err := websocket.JSON.Receive(ws, &m); err != nil {
				return err
			}
			if m.Type == "error" {
				return nil
			}
		}
	}
	if err := raw(1000); err != nil {
		t.Fatalf("the control, a small frame: %v", err)
	}
	if err := raw(maxFrame + 1000); err == nil {
		t.Fatal("a frame over the limit was read")
	}
}

// A log level the host doesn't know is refused, not logged as info. The levels the SDK
// documents are the controls, and "warning" is taken as warn.
func TestLogLevelsAreChecked(t *testing.T) {
	cl, _, _, s, _ := setupWith(t, keys, 3000, func(*testbox.Box, commit.Actor, string) {})
	var logged bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for lvl, want := range map[string]int{"debug": 204, "info": 204, "warn": 204, "error": 204, "warning": 204, "fatal": 400, "trace": 400, "": 400, "ERROR": 400} {
		body := `{"level":"` + lvl + `","message":"m-` + lvl + `"}`
		if code, out := do(t, cl, http.MethodPost, "/addon/log", body); code != want {
			t.Errorf("level %q: %d %s, want %d", lvl, code, out, want)
		}
	}
	if strings.Contains(logged.String(), "m-fatal") || strings.Contains(logged.String(), "m-trace") {
		t.Errorf("a refused level was logged:\n%s", logged.String())
	}
	if !strings.Contains(logged.String(), "level=WARN msg=m-warning") {
		t.Errorf("warning wasn't taken as warn:\n%s", logged.String())
	}
}

// A read, status and row status share a bucket of their own: past its burst they are refused with
// 429 and counted, and a refill brings them back. The control is a call within the burst.
func TestAddonOtherCallsAreRated(t *testing.T) {
	cl, _, b, _, _ := setupWith(t, keys, 3000, func(b *testbox.Box, a commit.Actor, c string) {})
	for _, path := range []string{"/addon/ready", "/addon/status"} {
		if code, _ := do(t, cl, http.MethodPost, path, `{"status":"ok"}`); code != http.StatusNoContent {
			t.Fatalf("%s within the burst: %d", path, code)
		}
	}
	refused := false
	for i := 0; i < 2000 && !refused; i++ {
		code, _ := do(t, cl, http.MethodPost, "/addon/status", `{"status":"ok"}`)
		refused = code == http.StatusTooManyRequests
	}
	if !refused {
		t.Fatal("2000 status calls at once were never refused")
	}
	if code, _ := do(t, cl, http.MethodGet, "/rest/test/tunnel", ""); code != http.StatusTooManyRequests {
		t.Fatalf("a read with the bucket spent: %d", code)
	}
	if code, _ := do(t, cl, http.MethodGet, "/addon/published?path=/test/tunnel", ""); code != http.StatusTooManyRequests {
		t.Fatalf("a published list with the bucket spent: %d", code)
	}
	if b.Engine.AddonWritesRefused("keys") == 0 {
		t.Fatal("the refusals were not counted")
	}
	b.Clock.Advance(2 * time.Second)
	if code, _ := do(t, cl, http.MethodPost, "/addon/status", `{"status":"ok"}`); code != http.StatusNoContent {
		t.Fatalf("the control, after the refill: %d", code)
	}
	if code, _ := do(t, cl, http.MethodGet, "/addon/published?path=/test/tunnel", ""); code != http.StatusOK {
		t.Fatalf("the control, a published list after the refill: %d", code)
	}
}
