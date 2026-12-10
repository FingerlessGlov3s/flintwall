package api

import (
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

// The event socket, GET /rest/events with a WebSocket upgrade (A-3478): the core's messages to the web
// UI (alarms, commits, the user's candidates, safe mode, session ends, jobs, notices), numbered and
// resumable, and the ping that tells the core a session's path is alive. The messages and their
// audiences are in commit/eventhub.go. A page may also subscribe on it to the status and list reads its windows
// show, and to a live tail of the log, which the core then pushes as they change (A-4720, commit/pushhub.go); the
// REST reads stay, for a page whose socket is down and for every other client.

// eventPing is how often the socket pings. A socket that has not answered the last two is closed, which
// releases the safe-mode attachment it held (a path that dies without a reset ends it in about 30 s, not
// when TCP gives up). Tests shorten it.
var eventPing = 10 * time.Second

// maxEventFrame is the most a client may send: a pong or a resume is a few hundred bytes, a subscribe of every live
// read a page has (at most 64, each a path and a query) a few tens of kilobytes.
const maxEventFrame = 64 << 10

func init() { extraRoutes["events"] = onEvents }

func onEvents(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if len(rest) != 0 || r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	if a.Token != "" {
		writeProblem(w, http.StatusForbidden, schema.Problem{Severity: schema.SevError, Code: "E-EVENTS-2", Rule: "events", Path: r.URL.Path,
			Message: "an API token's requests each stand alone: the event socket is for a session"})
		return
	}
	hub := s.e.EventHub()
	sock, why := hub.Open(a)
	if sock == nil {
		writeProblem(w, http.StatusTooManyRequests, schema.Problem{Severity: schema.SevError, Code: "E-EVENTS-1", Rule: "events", Path: r.URL.Path, Message: why})
		return
	}
	defer sock.Close()
	// The socket is the web process's, or a local client's: there is no browser origin here to check, as
	// the web process checks the Origin of the upgrade before it passes it on.
	srv := websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: func(ws *websocket.Conn) {
		push := hub.Push()
		push.SetReader(s.PushRead)
		ps := push.Attach(sock)
		defer ps.Close()
		serveEvents(hub, sock, ws, s.e.SessionDone(a.Session), ps, func(typ string, raw []byte) { s.onPushMsg(ps, typ, raw) })
	}}
	srv.ServeHTTP(w, r)
}

func serveEvents(hub *commit.Hub, sock *commit.HubSock, ws *websocket.Conn, sessionDone <-chan struct{}, ps *commit.PushSock, onPush func(string, []byte)) {
	ws.PayloadType = websocket.TextFrame
	ws.MaxPayloadBytes = maxEventFrame
	var wmu sync.Mutex
	send := func(b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return websocket.Message.Send(ws, string(b))
	}
	// The hello is the first message, before anything the hub has queued. It says what can be pushed (A-4733).
	hello := hub.Hello()
	if ps != nil {
		hello.Body["push"] = pushCapabilities(hub.Push())
	}
	if err := send(hello.JSON()); err != nil {
		return
	}
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); ws.Close() }) }
	defer stop()

	var kick <-chan struct{}
	if ps != nil {
		kick = ps.Kick()
	}
	go func() {
		for {
			select {
			case m, ok := <-sock.C:
				if !ok {
					stop()
					return
				}
				if send(m.JSON()) != nil {
					stop()
					return
				}
				if m.Type == "session" && m.Body["op"] == "ended" {
					stop()
					return
				}
			case <-kick:
				// The subscriptions' latest: taken when this writer is free, so a page that reads slowly is sent
				// the newest answer whole rather than every one in between.
				for _, f := range ps.Take() {
					if send(f) != nil {
						stop()
						return
					}
				}
			case <-done:
				return
			}
		}
	}()
	if sessionDone != nil {
		go func() {
			select {
			case <-sessionDone:
				stop()
			case <-done:
			}
		}()
	}
	var unanswered atomic.Int32
	go func() {
		t := time.NewTicker(eventPing)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if unanswered.Load() >= 2 {
					// Two pings in a row with no pong: the path is dead, whatever TCP says. The
					// attachment goes first, so the guard's grace does not wait on the close.
					sock.Detach()
					stop()
					return
				}
				unanswered.Add(1)
				if send(mustJSON(map[string]any{"type": "ping", "t": time.Now().UnixMilli()})) != nil {
					stop()
					return
				}
			}
		}
	}()
	first := true
	for {
		var msg string
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			return
		}
		var m struct {
			Type     string `json:"type"`
			Instance string `json:"instance"`
			After    int64  `json:"after"`
		}
		if json.Unmarshal([]byte(msg), &m) != nil {
			continue
		}
		switch m.Type {
		case "pong":
			unanswered.Store(0)
		case "resume":
			// Only as the first message: a later one would replay what the socket has already sent.
			if first {
				sock.Resume(m.Instance, m.After)
			}
		case "subscribe", "unsubscribe", "resync":
			if onPush != nil {
				onPush(m.Type, []byte(msg))
			}
		}
		first = false
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
