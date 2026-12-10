package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

func init() {
	extraRoutes["terminal"] = onTerminal
}

// terminalPing is how often the core pings a terminal's socket with {"type":"ping"}, which the page answers
// with {"type":"pong"}. A path that dies without a reset ends the program after two unanswered pings, in about 20
// seconds, not when the web session's idle limit or its lifetime comes. Tests shorten it.
var terminalPing = 10 * time.Second

// maxTerminalFrame is the most one frame from the page may hold: keys and a resize are small.
const maxTerminalFrame = 64 << 10

// frame is one WebSocket message with its kind, which the library's own codecs drop on the way in.
type frame struct {
	typ  byte
	data []byte
}

var frameCodec = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		f := v.(frame)
		return f.data, f.typ, nil
	},
	Unmarshal: func(data []byte, payloadType byte, v any) error {
		*(v.(*frame)) = frame{typ: payloadType, data: data}
		return nil
	},
}

// onTerminal is GET /rest/terminal?rows=&cols=&term=&candidate=, a WebSocket carrying a terminal that runs the
// CLI as the user (A-3489). Binary frames from the page are keys and text frames are control messages
// ({"type":"resize","rows":40,"cols":120}, and {"type":"pong"} for each {"type":"ping"} the core sends); from the core binary frames are output, and the last text
// frame is {"type":"exit","code":0}. Only a web session may open one.
func onTerminal(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if r.Method != http.MethodGet || len(rest) != 0 {
		methodNotAllowed(w, r)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TERM-1", Rule: "terminal", Path: r.URL.Path,
			Message: "a terminal is a WebSocket: ask for the upgrade"})
		return
	}
	// The handshake is checked before the program is started and anything is audited: a request that is not a
	// WebSocket upgrade the library would complete starts nothing.
	if r.Header.Get("Sec-WebSocket-Version") != "13" || len(r.Header.Get("Sec-WebSocket-Key")) != 24 || !headerHasToken(r.Header, "Connection", "upgrade") {
		writeProblem(w, http.StatusBadRequest, schema.Problem{Severity: schema.SevError, Code: "E-TERM-1", Rule: "terminal", Path: r.URL.Path,
			Message: "a terminal is a WebSocket: the upgrade request is not a complete one"})
		return
	}
	q := r.URL.Query()
	rows, _ := strconv.Atoi(q.Get("rows"))
	cols, _ := strconv.Atoi(q.Get("cols"))
	t, err := s.e.OpenTerminal(a, rows, cols, q.Get("term"), q.Get("candidate"))
	if err != nil {
		s.writeErr(w, err)
		return
	}
	srv := websocket.Server{
		// The web process has checked the page's origin before it passed the upgrade on, and the
		// socket it came by is its own.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(ws *websocket.Conn) {
			ws.MaxPayloadBytes = maxTerminalFrame
			serveTerminal(s, ws, t)
		},
	}
	srv.ServeHTTP(w, r)
	// A handshake that failed before the handler ran leaves the program with no one to talk to.
	t.Proc.Kill()
}

// headerHasToken says a comma-separated header holds the token, as Connection holds upgrade.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

func serveTerminal(s *Server, ws *websocket.Conn, t *commit.TerminalSession) {
	out := make(chan struct{})
	var sendMu sync.Mutex // the output and the ping both write the socket
	var unanswered atomic.Int32
	pingDone := make(chan struct{})
	defer close(pingDone)
	go func() {
		tick := time.NewTicker(terminalPing)
		defer tick.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-tick.C:
				if unanswered.Load() >= 2 {
					t.Proc.Kill() // the path is dead whatever TCP says: the program is not left running
					return
				}
				unanswered.Add(1)
				sendMu.Lock()
				err := frameCodec.Send(ws, frame{typ: websocket.TextFrame, data: []byte(`{"type":"ping"}`)})
				sendMu.Unlock()
				if err != nil {
					t.Proc.Kill()
					return
				}
			}
		}
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 32<<10)
		for {
			n, err := t.Proc.PTY.Read(buf)
			if n > 0 {
				sendMu.Lock()
				serr := frameCodec.Send(ws, frame{typ: websocket.BinaryFrame, data: append([]byte(nil), buf[:n]...)})
				sendMu.Unlock()
				if serr != nil {
					err = serr
				}
			}
			if err != nil {
				break
			}
		}
		t.Drained()
	}()
	go func() {
		for {
			var f frame
			if err := frameCodec.Receive(ws, &f); err != nil {
				t.Proc.Kill()
				return
			}
			switch f.typ {
			case websocket.BinaryFrame:
				// Only what is typed is the user being there: a resize, or a page that sends one on a timer, is not (A-3977).
				s.e.TerminalActivity(t.ID)
				if _, err := t.Proc.PTY.Write(f.data); err != nil {
					return
				}
			case websocket.TextFrame:
				var m struct {
					Type string `json:"type"`
					Rows int    `json:"rows"`
					Cols int    `json:"cols"`
				}
				if json.Unmarshal(f.data, &m) != nil {
					break
				}
				switch m.Type {
				case "resize":
					t.Proc.Resize(m.Rows, m.Cols)
				case "pong":
					unanswered.Store(0)
				}
			}
		}
	}()
	<-out
	select {
	case <-t.Proc.Done():
	case <-time.After(2 * time.Second):
		t.Proc.Kill()
	}
	code := 0
	var ee *exec.ExitError
	if err := t.Proc.Wait(); errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	msg, _ := json.Marshal(map[string]any{"type": "exit", "code": code})
	sendMu.Lock()
	frameCodec.Send(ws, frame{typ: websocket.TextFrame, data: msg})
	sendMu.Unlock()
}
