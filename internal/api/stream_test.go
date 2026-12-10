package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
)

// streamBox is an engine with the stand-in tool, served on a Unix socket. Who a request is from is
// read from headers: X-Test-Tools: no takes the tools permission away, and X-Test-Session names
// the session it belongs to.
type streamBox struct {
	*testbox.Box
	tool *testbox.Tool
	sock string
}

func newStreamBox(t *testing.T) *streamBox {
	t.Helper()
	tl := testbox.NewTool()
	b := testbox.NewWith(t, testbox.With{Objects: testbox.ToolObjects(), Subsystems: []recon.Subsystem{tl}})
	identify := func(r *http.Request) (commit.Actor, error) {
		a := commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms(), Session: r.Header.Get("X-Test-Session")}
		if r.Header.Get("X-Test-Tools") == "no" {
			a.Perms = map[commit.Perm]bool{commit.PermRead: true, commit.PermCommit: true}
		}
		return a, nil
	}
	srv, err := api.New(b.Engine, identify, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "st")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &streamBox{Box: b, tool: tl, sock: sock}
}

const pingRun = "/rest/tool/ping/action/run"

// post sends a request on a connection of its own, and gives the response with its body unread.
func (s *streamBox) post(t *testing.T, path string, body map[string]any, headers map[string]string) *http.Response {
	t.Helper()
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "http://flintwall"+path, bytes.NewReader(data))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", s.sock)
	}}}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// ended waits for the stand-in's run to end, and gives what ended it.
func (s *streamBox) ended(t *testing.T, within time.Duration) error {
	t.Helper()
	select {
	case cause := <-s.tool.Ended:
		return cause
	case <-time.After(within):
		t.Fatalf("the run didn't end within %s", within)
		return nil
	}
}

// running says the stand-in's run hasn't ended, after a pause long enough for several lines.
func (s *streamBox) stillRunning(t *testing.T, what string) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	select {
	case cause := <-s.tool.Ended:
		t.Fatalf("%s: the run ended (%v), and shouldn't have", what, cause)
	default:
	}
}

type streamLine struct {
	Text   *string        `json:"text"`
	Result map[string]any `json:"result"`
	Error  map[string]any `json:"error"`
}

func readLine(t *testing.T, br *bufio.Reader) streamLine {
	t.Helper()
	b, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("reading a line: %v (%q)", err, b)
	}
	var l streamLine
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatalf("not a JSON line: %q", b)
	}
	return l
}

// A watched run's lines arrive while it's going, and it ends when the caller goes (A-520). The
// controls: the same run keeps going while the caller stays, and unwatched, count 0 is refused, as
// a run nobody watches can't be stopped by Ctrl-C.
func TestStreamSendsLinesAsTheyComeAndEndsWhenTheCallerGoes(t *testing.T) {
	s := newStreamBox(t)
	res := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 0}, nil)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(res.Body)
	for i := 1; i <= 3; i++ {
		if l := readLine(t, br); l.Text == nil || *l.Text != fmt.Sprintf("line %d", i) {
			t.Fatalf("line %d: %+v", i, l)
		}
	}
	// Three lines were read with few more made: they came as they were made, not held in a buffer.
	if made := s.tool.Made.Load(); made > 20 {
		t.Errorf("the third line was read when %d had been made: lines are being held", made)
	}
	// And the run is going: they came before its end.
	s.stillRunning(t, "with the caller still reading")
	res.Body.Close()
	if cause := s.ended(t, 3*time.Second); cause == nil || errors.Is(cause, recon.ErrStopped) {
		t.Errorf("the caller going should end the run, as something other than a stop: %v", cause)
	}
	// Unwatched, count 0 can't be stopped by anyone watching, so it's refused.
	res = s.post(t, pingRun, map[string]any{"address": "192.0.2.1", "count": 0}, nil)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode == 200 || !strings.Contains(string(body), "watching") {
		t.Errorf("count 0 unwatched: %d %s", res.StatusCode, body)
	}
	// And a counted run streamed ends by itself, with its result last.
	res = s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 2}, nil)
	br = bufio.NewReader(res.Body)
	readLine(t, br)
	readLine(t, br)
	if l := readLine(t, br); l.Result == nil || fmt.Sprint(l.Result["sent"]) != "2" || l.Result["stopped"] != false {
		t.Errorf("the result should follow the lines: %+v", l)
	}
	res.Body.Close()
	if cause := s.ended(t, time.Second); cause != nil {
		t.Errorf("a counted run ends by itself: %v", cause)
	}
}

// relay opens the CLI's relay for a run, and gives the connection and its reader after the 101.
func (s *streamBox) relay(t *testing.T, body map[string]any) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	data, _ := json.Marshal(body)
	fmt.Fprintf(conn, "POST %s?stream=1 HTTP/1.1\r\nHost: flintwall\r\nUpgrade: %s\r\nConnection: Upgrade\r\nContent-Length: %d\r\n\r\n%s", pingRun, api.StreamUpgrade, len(data), data)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, res
}

func key(t *testing.T, conn net.Conn, b byte) {
	t.Helper()
	frame := []byte{api.FrameData, 0, 1, b}
	binary.BigEndian.PutUint16(frame[1:3], 1)
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
}

// Over the relay, Ctrl-C stops the run, which then sends what it has, its summary, and its result.
// The control: another key doesn't stop it.
func TestStreamRelayCtrlCStopsTheRunWithItsSummary(t *testing.T) {
	s := newStreamBox(t)
	conn, br, res := s.relay(t, map[string]any{"address": "192.0.2.1", "count": 0})
	if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != api.StreamUpgrade {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	if l := readLine(t, br); l.Text == nil || *l.Text != "line 1" {
		t.Fatalf("%+v", l)
	}
	key(t, conn, 'q')
	s.stillRunning(t, "after a key that isn't Ctrl-C")
	key(t, conn, 0x03)
	var texts []string
	var result map[string]any
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; result == nil; i++ {
		if i > 100 {
			t.Fatalf("a hundred lines after Ctrl-C, and no result: %v", texts[len(texts)-3:])
		}
		l := readLine(t, br)
		switch {
		case l.Text != nil:
			texts = append(texts, *l.Text)
		case l.Result != nil:
			result = l.Result
		default:
			t.Fatalf("%+v", l)
		}
	}
	if len(texts) == 0 || !strings.HasPrefix(texts[len(texts)-1], "summary: ") || result["stopped"] != true {
		t.Errorf("Ctrl-C should end with the summary and a stopped result: %v %v", texts, result)
	}
	if cause := s.ended(t, time.Second); !errors.Is(cause, recon.ErrStopped) {
		t.Errorf("Ctrl-C is a stop: %v", cause)
	}
	// The connection closes after the result.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
		t.Errorf("nothing should follow the result: %q %v", rest, err)
	}

	// The relay going ends the run too, as something other than a stop.
	conn, br, _ = s.relay(t, map[string]any{"address": "192.0.2.1", "count": 0})
	readLine(t, br)
	conn.Close()
	if cause := s.ended(t, 3*time.Second); cause == nil || errors.Is(cause, recon.ErrStopped) {
		t.Errorf("the relay closing should end the run: %v", cause)
	}
}

// A failure before any output is an ordinary error response, with its status, on both kinds of
// stream, so the CLI says it as it says any other. One after output is the last line.
func TestStreamErrors(t *testing.T) {
	s := newStreamBox(t)
	res := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.99", "count": 1}, nil)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 500 || !strings.Contains(string(body), "no route to 192.0.2.99") || !strings.Contains(res.Header.Get("Content-Type"), "problem") {
		t.Errorf("a failure before output: %d %s", res.StatusCode, body)
	}
	res = s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 1}, map[string]string{"X-Test-Tools": "no"})
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("no tools permission should be refused before anything runs: %d %s", res.StatusCode, body)
	}
	select {
	case <-s.tool.Started:
		t.Errorf("the refused run started")
	default:
	}
	_, _, rres := s.relay(t, map[string]any{"address": "192.0.2.99", "count": 1})
	body, _ = io.ReadAll(rres.Body)
	if rres.StatusCode != 500 || !strings.Contains(string(body), "no route") {
		t.Errorf("a failure before output, over the relay: %d %s", rres.StatusCode, body)
	}
	res = s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.98", "count": 3}, nil)
	br := bufio.NewReader(res.Body)
	if l := readLine(t, br); l.Text == nil || *l.Text != "line 1" {
		t.Fatalf("%+v", l)
	}
	if l := readLine(t, br); l.Error == nil || fmt.Sprint(l.Error["status"]) != "500" || !strings.Contains(fmt.Sprint(l.Error["detail"]), "failed after a line") {
		t.Errorf("a failure after output should be the last line: %+v", l)
	}
	res.Body.Close()
}

// The session a watched run belongs to ending ends the run, as the session ending stops a shell.
// The control is the same run going on before that.
func TestStreamEndsWithItsSession(t *testing.T) {
	s := newStreamBox(t)
	a := s.Session("alice")
	res := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 0}, map[string]string{"X-Test-Session": a.Session})
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	readLine(t, br)
	s.stillRunning(t, "with the session open")
	if err := s.Engine.EndSession(a); err != nil {
		t.Fatal(err)
	}
	if cause := s.ended(t, 3*time.Second); cause == nil || errors.Is(cause, recon.ErrStopped) {
		t.Errorf("the session ending should end the run: %v", cause)
	}
}
