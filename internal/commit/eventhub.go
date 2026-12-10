package commit

import (
	"encoding/json"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The event hub fans the engine's bus out to the web UI's event sockets (A-3478). It subscribes once,
// numbers each message with one counter for the core's life, keeps the last hubRing in a ring so a
// socket that reconnects can resume, and gives each socket its own bounded queue so a socket that
// stops reading costs only itself: the bus never blocks, so a commit never waits for a browser.

const (
	// hubRing is how many messages the hub keeps for a resume, and the bus subscription's depth.
	hubRing = 1024
	// sockQueue is how many messages one socket may be behind before it is emptied and told of a gap.
	sockQueue = 256
	// MaxSocketsPerSession and MaxSockets are the limits on open event sockets.
	MaxSocketsPerSession = 4
	// MaxSockets is above what the default 20 web sessions may open between them (4 each), so a full house of
	// administrators is not refused its page's socket by the box.
	MaxSockets = 128
)

// HubMessage is one message of the event socket. Seq is zero for the ones with none (hello, ping, gap).
type HubMessage struct {
	Seq  int64
	Type string
	Body map[string]any
	// aud says whether an actor may be sent the message; nil is everyone who may read.
	aud func(Actor) bool
	// full says whether an actor is sent the message's detail too: a reason that can hold a value or an
	// address goes to an actor that may read everything, the others get the message without it.
	full func(Actor) bool
}

// JSON is the message as one text frame.
func (m HubMessage) JSON() []byte {
	out := make(map[string]any, len(m.Body)+2)
	for k, v := range m.Body {
		out[k] = v
	}
	out["type"] = m.Type
	if m.Seq > 0 {
		out["seq"] = m.Seq
	}
	b, _ := json.Marshal(out)
	return b
}

// Hub is the event hub. Engine.EventHub makes it.
type Hub struct {
	e        *Engine
	instance string
	sub      *Subscription
	stop     func()

	mu    sync.Mutex
	seq   int64
	ring  []HubMessage
	socks map[*HubSock]struct{}

	// push is the status push's registry (pushhub.go), made on first use.
	push     *PushReg
	pushOnce sync.Once
}

// HubSock is one open event socket.
type HubSock struct {
	h     *Hub
	actor Actor
	// rights is the actor's rights under the running config of revision rightsRev: what the socket is sent
	// follows a commit that narrows them, as each request does.
	rights    Actor
	rightsRev int
	// C is the socket's queue: the messages to send, in order.
	C chan HubMessage

	attach func() // releases the safe-mode attachment, nil when there is none
	// detached is set when the socket stopped answering its pings: it is not attached again, whatever
	// safe mode does next, for the little time the socket stays open.
	detached bool
}

// Instance is an id made when the core started: a client that sees it change knows the core restarted,
// and what it kept from the old one (a sequence number, a status) is no longer true.
func (e *Engine) Instance() string {
	e.instanceOnce.Do(func() { e.instance = schema.NewID() })
	return e.instance
}

// Build is the image's version, as the core was started with it.
func (e *Engine) Build() string { return e.opts.Version }

// EventHub returns the engine's event hub, made on first use. It runs until the engine's Close.
func (e *Engine) EventHub() *Hub {
	e.hubOnce.Do(func() {
		h := &Hub{e: e, instance: e.Instance(), socks: map[*HubSock]struct{}{}}
		h.sub, h.stop = e.SubscribeN(hubRing)
		e.hub = h
		go h.run()
	})
	return e.hub
}

// Instance is the id made when the core started: a client that sees it change knows the core restarted.
func (h *Hub) Instance() string { return h.instance }

func (h *Hub) run() {
	for ev := range h.sub.C {
		h.ingest(ev)
	}
}

// Close stops the hub and every socket's queue.
func (h *Hub) Close() {
	h.stop()
	h.pushOnce.Do(func() {}) // a registry made before is seen; none is made after
	if h.push != nil {
		h.push.close()
	}
	h.mu.Lock()
	var rels []func()
	for s := range h.socks {
		if s.attach != nil {
			rels = append(rels, s.attach)
			s.attach = nil
		}
		close(s.C)
		delete(h.socks, s)
	}
	h.mu.Unlock()
	for _, rel := range rels {
		rel()
	}
}

// Hello is the first message of a socket.
func (h *Hub) Hello() HubMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.helloLocked()
}

func (h *Hub) helloLocked() HubMessage {
	return HubMessage{Type: "hello", Body: map[string]any{"seq": h.seq, "instance": h.instance, "build": h.e.opts.Version, "schema-version": schema.Version}}
}

// Limit says why an actor may not open another socket, or "" when it may.
func (h *Hub) Limit(a Actor) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.limitLocked(a)
}

func (h *Hub) limitLocked(a Actor) string {
	if len(h.socks) >= MaxSockets {
		return "this box already has the most event sockets it serves"
	}
	// A socket is counted for its session; one with no session (a local client) is counted for its user, so one
	// of them cannot hold every socket the box has.
	n := 0
	for s := range h.socks {
		if a.Session != "" && s.actor.Session == a.Session || a.Session == "" && s.actor.Session == "" && s.actor.User == a.User {
			n++
		}
	}
	if n >= MaxSocketsPerSession {
		return "this session already has the most event sockets it may open"
	}
	return ""
}

// Open adds a socket for an actor. It reports why not when a limit is reached. A socket whose session
// holds safe mode is attached to the guard, as the CLI's held connection is.
func (h *Hub) Open(a Actor) (*HubSock, string) {
	h.mu.Lock()
	if why := h.limitLocked(a); why != "" {
		h.mu.Unlock()
		return nil, why
	}
	s := &HubSock{h: h, actor: a, C: make(chan HubMessage, sockQueue)}
	h.socks[s] = struct{}{}
	h.mu.Unlock()
	s.reattach()
	return s, ""
}

// Resume replays what a socket missed, from after its client's last seq, when the instance is this
// core's and the ring still has it; otherwise the socket is told of a gap. It is only for the first
// message a client sends: the queue is emptied first, as what came in since the socket opened is in the
// ring and is replayed from there.
func (s *HubSock) Resume(instance string, after int64) {
	h := s.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.socks[s]; !ok {
		return
	}
	drain(s.C)
	if instance != h.instance || after > h.seq || (after < h.seq && (len(h.ring) == 0 || h.ring[0].Seq > after+1)) {
		s.C <- HubMessage{Type: "gap", Body: map[string]any{"missed": -1}}
		return
	}
	var replay []HubMessage
	for _, m := range h.ring {
		if v, ok := s.view(m); ok && m.Seq > after {
			replay = append(replay, v)
		}
	}
	if len(replay) > sockQueue {
		s.C <- HubMessage{Type: "gap", Body: map[string]any{"missed": len(replay)}}
		return
	}
	for _, m := range replay {
		s.C <- m
	}
}

// Close takes the socket out of the hub and releases its safe-mode attachment.
func (s *HubSock) Close() {
	h := s.h
	h.mu.Lock()
	if _, ok := h.socks[s]; ok {
		delete(h.socks, s)
		close(s.C)
	}
	h.mu.Unlock()
	s.release()
}

// Actor is who the socket is for.
func (s *HubSock) Actor() Actor { return s.actor }

// Detach releases the safe-mode attachment: what a socket that stops answering its pings does, so the
// guard's grace starts for it (once it is the last one of the session).
func (s *HubSock) Detach() {
	s.h.mu.Lock()
	s.detached = true
	s.h.mu.Unlock()
	s.release()
}

func (s *HubSock) release() {
	s.h.mu.Lock()
	rel := s.attach
	s.attach = nil
	s.h.mu.Unlock()
	if rel != nil {
		rel()
	}
}

// reattach attaches the socket to the guard when its session holds safe mode.
func (s *HubSock) reattach() {
	if s.actor.Session == "" {
		return
	}
	// A socket that is closed or has been let go is not attached, and not attached and let go again, which
	// would count as a sign of life from the owner.
	s.h.mu.Lock()
	_, open := s.h.socks[s]
	skip := !open || s.detached
	s.h.mu.Unlock()
	if skip {
		return
	}
	st := s.h.e.SafeModeStatus()
	if st == nil || st.Session != s.actor.Session {
		return
	}
	rel, err := s.h.e.Attach(s.actor)
	if err != nil {
		return
	}
	s.h.mu.Lock()
	_, open = s.h.socks[s]
	if open && !s.detached && s.attach == nil {
		s.attach = rel
		rel = nil
	}
	s.h.mu.Unlock()
	if rel != nil {
		rel()
	}
}

func drain(c chan HubMessage) {
	for {
		select {
		case <-c:
		default:
			return
		}
	}
}

// sees is whether the message is one this socket's actor is sent, by its rights now.
func (s *HubSock) sees(m HubMessage) bool {
	_, ok := s.view(m)
	return ok
}

// view is the message as this socket's actor may have it, and whether it may have it at all.
func (s *HubSock) view(m HubMessage) (HubMessage, bool) {
	a := s.now()
	if !a.Can(PermRead) || m.aud != nil && !m.aud(a) {
		return m, false
	}
	if m.full != nil && !m.full(a) {
		body := make(map[string]any, len(m.Body))
		for k, v := range m.Body {
			if k != "detail" {
				body[k] = v
			}
		}
		m.Body = body
	}
	return m, true
}

// readsAll is whether an actor may read every path: what an event about no path in particular is for.
func readsAll(a Actor) bool { return a.CanRead("/") }

// pathlessNeeds are the paths an event of a kind with no path of its own is about: an actor held to other
// paths is not sent it. A kind not listed needs the whole config to be read (A-4076).
func pathlessNeeds(kind string) []string {
	switch {
	case strings.HasPrefix(kind, "dhcp-client."):
		return []string{"/ip/dhcp-client", "/ipv6/dhcp-client"}
	case strings.HasPrefix(kind, "ppp."):
		return []string{"/interface/pppoe-client", "/interface/l2tp-client"}
	}
	return nil
}

// now is the socket's actor with the rights the running config gives it, read again after each commit.
func (s *HubSock) now() Actor {
	if s.h.e == nil {
		return s.actor
	}
	rev, cfg := s.h.e.Running()
	if s.rightsRev != rev || s.rights.User == "" {
		s.rights, s.rightsRev = rightsNow(cfg, s.actor), rev
	}
	return s.rights
}

// rightsNow is an actor with the rights cfg gives it now: its user's group, or its token's scope and
// permissions within that group, and none when the user or token is gone or disabled. The box itself and
// root take none of theirs from the config.
func rightsNow(cfg *schema.Config, a Actor) Actor {
	if a.Via == "system" || a.User == "root" || a.Owner != "" || a.Session == "" && a.Token == "" {
		return a // the box, root, an addon, or no login at all (the core's own readers): nothing in cfg is theirs
	}
	none := a
	none.Perms, none.Allow, none.AllowPlain = map[Perm]bool{}, func(string, string) bool { return false }, func(string, string) bool { return false }
	var user schema.Row
	found := false
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == a.User {
			user, found = r, true
		}
	}
	if !found && a.Allow == nil {
		return a // an actor with no path limit and no row: not a user's login (the core's own, a test's)
	}
	if !found || user.Get("disabled").Bool() {
		return none
	}
	var n Actor
	if a.Token != "" {
		_, name, _ := strings.Cut(a.Token, "/")
		var tok schema.Row
		ok := false
		for _, r := range cfg.Rows(system.TokenPath) {
			if r.Get("user").Str() == user.ID && r.Get("name").Str() == name {
				tok, ok = r, true
			}
		}
		g, gok := auth.Resolve(cfg, user.Get("group").Str())
		if !ok || !gok || tok.Get("disabled").Bool() {
			return none
		}
		n = tokenActor(cfg, g, a.User, name, tok)
	} else {
		n = userActor(cfg, a.User, user)
	}
	n.Via, n.Source, n.Local, n.Auth, n.Session, n.Token = a.Via, a.Source, a.Local, a.Auth, a.Session, a.Token
	return n
}

// ingest numbers one bus event, keeps it for a resume and queues it to each socket that may see it.
func (h *Hub) ingest(ev Event) {
	m, ok := h.message(ev)
	if !ok {
		return
	}
	h.mu.Lock()
	h.seq++
	m.Seq = h.seq
	h.ring = append(h.ring, m)
	if len(h.ring) > hubRing {
		h.ring = h.ring[len(h.ring)-hubRing:]
	}
	var reattach []*HubSock
	for s := range h.socks {
		if m.Type == "safe-mode" {
			if s.attach != nil {
				rel := s.attach
				s.attach = nil
				defer rel()
			}
			reattach = append(reattach, s)
		}
		v, ok := s.view(m)
		if !ok {
			continue
		}
		select {
		case s.C <- v:
		default:
			// Behind by a whole queue: it is emptied, and the client reads the state again.
			n := len(s.C) + 1
			drain(s.C)
			s.C <- HubMessage{Type: "gap", Body: map[string]any{"missed": n}}
		}
	}
	h.mu.Unlock()
	for _, s := range reattach {
		s.reattach()
	}
}

// message maps a bus event to the socket's message. An unknown kind is an "event".
func (h *Hub) message(ev Event) (HubMessage, bool) {
	kind, op, _ := strings.Cut(ev.Kind, ".")
	body := map[string]any{}
	for k, v := range ev.Data {
		body[k] = v
	}
	switch kind {
	case "alarm":
		if op == "severity" {
			op = "changed"
		}
		body["op"] = op
		return HubMessage{Type: "alarm", Body: body, aud: func(a Actor) bool { return a.CanRead(system.HealthPath) }}, true
	case "commit":
		body["result"] = op
		setRev(body, ev)
		return HubMessage{Type: "commit", Body: body, full: readsAll}, true
	case "confirm":
		body["result"] = "confirm-" + op
		setRev(body, ev)
		return HubMessage{Type: "commit", Body: body}, true
	case "candidate":
		body["op"] = op
		user := ev.User
		return HubMessage{Type: "candidate", Body: body, aud: func(a Actor) bool { return user != "" && a.User == user }}, true
	case "safe-mode":
		body["op"] = op
		return HubMessage{Type: "safe-mode", Body: body}, true
	case "session":
		// The web session's code publishes the user, session and reason in Detail until an event carries
		// them as fields.
		if ev.Session == "" {
			ev.User, ev.Session, body["reason"] = sessionDetail(ev.Detail)
		}
		body["op"] = map[string]string{"idle-warning": "ending", "end": "ended"}[op]
		if body["op"] == "" {
			body["op"] = op
		}
		id := ev.Session
		return HubMessage{Type: "session", Body: body, aud: func(a Actor) bool { return id != "" && a.Session == id }}, true
	case "job":
		body["op"] = map[string]string{"progress": "progress", "end": "end"}[op]
		if body["op"] == "" {
			body["op"] = op
		}
		user := ev.User
		return HubMessage{Type: "job", Body: body, aud: func(a Actor) bool { return user != "" && a.User == user }}, true
	case "notice", "control-plane":
		if _, ok := body["level"]; !ok {
			body["level"] = "info"
		}
		if _, ok := body["text"]; !ok {
			body["text"] = ev.Detail
		}
		if kind == "control-plane" {
			body["op"] = op
		}
		if ev.Path != "" {
			body["path"] = ev.Path
		}
		return HubMessage{Type: "notice", Body: body}, true
	}
	// The managed layer's writes are the engine's own bookkeeping, not something a window shows.
	if ev.Kind == "managed.write" {
		return HubMessage{}, false
	}
	body["kind"] = ev.Kind
	body["time"] = ev.Time
	if ev.Path != "" {
		body["path"] = ev.Path
	}
	if ev.Detail != "" {
		body["detail"] = ev.Detail
	}
	path := ev.Path
	user := ev.User
	needs := pathlessNeeds(ev.Kind)
	return HubMessage{Type: "event", Body: body, aud: func(a Actor) bool {
		if user != "" && a.User != user {
			return false
		}
		if path != "" {
			return a.CanRead(path)
		}
		// An event about no path: the DHCP client's carries an interface and what its lease gave, a PPP
		// session's its name and why it ended, a repair its first operation. It goes to the actors that
		// may read what it is about, or everything when nothing says.
		if !readsAll(a) {
			return false
		}
		for _, p := range needs {
			if !a.CanRead(p) {
				return false
			}
		}
		return true
	}}, true
}

func setRev(body map[string]any, ev Event) {
	if ev.Rev != 0 {
		body["revision"] = ev.Rev
	}
	if ev.Detail != "" {
		body["detail"] = ev.Detail
	}
}

// sessionDetail reads "user=U session=ID reason=R" (the reason is the rest, and may be absent).
func sessionDetail(d string) (user, session, reason string) {
	rest := d
	take := func(key string) string {
		i := strings.Index(rest, key+"=")
		if i < 0 {
			return ""
		}
		v := rest[i+len(key)+1:]
		if key != "reason" {
			if j := strings.IndexByte(v, ' '); j >= 0 {
				rest = v[j+1:]
				return v[:j]
			}
			rest = ""
		}
		return v
	}
	user = take("user")
	session = take("session")
	reason = take("reason")
	return
}
