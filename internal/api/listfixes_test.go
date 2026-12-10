package api_test

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
)

// A-3977: opening an event socket or a terminal is not the user being there, and an ordinary request
// is. A page that reconnects its socket after each drop must not keep its session from going idle. Control: an
// ordinary read moves the session's last-active time, and a request marked background does not.
func TestOpeningASocketIsNotActivity(t *testing.T) {
	b := newBox(t)
	sess := b.call("POST", "/rest/session", map[string]any{}, nil).json(t)["id"].(string)
	last := func() time.Time {
		info, ok := b.Engine.SessionInfo(sess)
		if !ok {
			t.Fatal("no session")
		}
		return info.LastActive
	}
	for _, c := range []struct {
		name    string
		method  string
		path    string
		headers hdr
		moves   bool
	}{
		{"events socket open", "GET", "/rest/events", hdr{api.HeaderSession: sess, "Upgrade": "websocket", "Connection": "Upgrade"}, false},
		{"terminal socket open", "GET", "/rest/terminal", hdr{api.HeaderSession: sess, "Upgrade": "websocket", "Connection": "Upgrade"}, false},
		{"a background poll", "GET", "/rest/status", hdr{api.HeaderSession: sess, api.HeaderBackground: "1"}, false},
		{"an ordinary read", "GET", "/rest/status", hdr{api.HeaderSession: sess}, true},
		{"a read of the same route's path without the upgrade", "GET", "/rest/events", hdr{api.HeaderSession: sess}, true},
	} {
		b.Clock.Advance(time.Minute)
		before := last()
		b.call(c.method, c.path, nil, c.headers)
		if moved := !last().Equal(before); moved != c.moves {
			t.Errorf("%s: last-active moved=%v, want %v", c.name, moved, c.moves)
		}
	}
}

// The history's after is the revision the last page ended at, and a bad one is refused (it used to read
// from the start with no limit). Pages follow to the end, each commit once, newest first.
func TestHistoryPagesByRevisionAndRefusesABadCursor(t *testing.T) {
	b := newBox(t)
	for i := 0; i < 7; i++ {
		c := b.candidate("alice")
		b.call("POST", "/rest/test/link", map[string]any{"name": "eth" + strconv.Itoa(i)}, ch(c))
		b.commit(c)
	}
	var revs []int
	after := ""
	for page := 0; page < 20; page++ {
		path := "/rest/history?limit=3"
		if after != "" {
			path += "&after=" + after
		}
		doc := b.call("GET", path, nil, nil).json(t)
		for _, c := range doc["commits"].([]any) {
			revs = append(revs, int(c.(map[string]any)["rev"].(float64)))
		}
		if doc["more"] != true {
			break
		}
		after = doc["next"].(string)
	}
	if len(revs) < 7 {
		t.Fatalf("%d commits read: %v", len(revs), revs)
	}
	for i := 1; i < len(revs); i++ {
		if revs[i] >= revs[i-1] {
			t.Fatalf("not newest first, each once: %v", revs)
		}
	}
	all := b.call("GET", "/rest/history?limit=1000", nil, nil).json(t)["commits"].([]any)
	if len(all) != len(revs) {
		t.Errorf("paged %d commits, read whole %d", len(revs), len(all))
	}
	for _, bad := range []string{"after=x&limit=1", "after=-1", "after=x", "limit=x"} {
		if r := b.call("GET", "/rest/history?"+bad, nil, nil); r.status != 400 {
			t.Errorf("%s: %d, want 400 (it read the whole history before): %.80s", bad, r.status, r.body)
		}
	}
	// The control: a limit alone is honoured, and a page with nothing after it says so.
	if doc := b.call("GET", "/rest/history?limit=1", nil, nil).json(t); len(doc["commits"].([]any)) != 1 || doc["more"] != true {
		t.Errorf("limit=1: %v", fmt.Sprint(doc))
	}
}

// A refusal for being over a limit says when to ask again; the box's own limit on event sockets is
// above what the default 20 web sessions may open between them; and a local client with no session is held to
// the per-session share as its user, so one cannot take every socket. Controls: under the limit nothing is
// refused and carries no Retry-After; another user is not held by this one's sockets.
func TestSocketLimitsSayWhenToAskAgainAndHoldASessionlessClient(t *testing.T) {
	b := newBox(t)
	hub := b.Engine.EventHub()
	sess := b.call("POST", "/rest/session", map[string]any{}, nil).json(t)["id"].(string)
	actor := commit.Actor{User: "alice", Via: "api", Session: sess, Perms: commit.AllPerms()}
	var held []*commit.HubSock
	for i := 0; i < commit.MaxSocketsPerSession; i++ {
		sock, why := hub.Open(actor)
		if sock == nil {
			t.Fatalf("socket %d refused: %s", i, why)
		}
		held = append(held, sock)
	}
	t.Cleanup(func() {
		for _, s := range held {
			s.Close()
		}
	})
	upgrade := hdr{api.HeaderSession: sess, "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
	r := b.call("GET", "/rest/events", nil, upgrade)
	if r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Errorf("over the session's sockets: %d, Retry-After %q", r.status, r.header.Get("Retry-After"))
	}
	if r := b.call("GET", "/rest/status", nil, hdr{api.HeaderSession: sess}); r.header.Get("Retry-After") != "" {
		t.Errorf("control: a read that was served carries Retry-After %q", r.header.Get("Retry-After"))
	}
	// No session: counted for the user.
	local := commit.Actor{User: "carol", Via: "api", Perms: commit.AllPerms()}
	for i := 0; i < commit.MaxSocketsPerSession; i++ {
		sock, why := hub.Open(local)
		if sock == nil {
			t.Fatalf("local socket %d refused: %s", i, why)
		}
		held = append(held, sock)
	}
	if sock, _ := hub.Open(local); sock != nil {
		sock.Close()
		t.Error("a client with no session took more than the per-session share")
	}
	other := commit.Actor{User: "dave", Via: "api", Perms: commit.AllPerms()}
	if sock, why := hub.Open(other); sock == nil {
		t.Errorf("control: another user was held by carol's sockets: %s", why)
	} else {
		held = append(held, sock)
	}
	if commit.MaxSockets < 20*commit.MaxSocketsPerSession {
		t.Errorf("the box's %d sockets are below what 20 web sessions of %d may open", commit.MaxSockets, commit.MaxSocketsPerSession)
	}
}
