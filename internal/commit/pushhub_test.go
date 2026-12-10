package commit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The status push's registry (A-4730 to A-4739). The reader here stands in for the REST read: it answers what it is
// told for each path, and refuses, as the API does, an actor whose rules do not read the path. The API's own test
// (internal/api/push_test.go) runs the real reads over a real socket.

type fakeReads struct {
	mu    sync.Mutex
	docs  map[string]string
	calls map[string]int
}

func newFakeReads() *fakeReads { return &fakeReads{docs: map[string]string{}, calls: map[string]int{}} }

func (f *fakeReads) set(path, doc string) {
	f.mu.Lock()
	f.docs[path] = doc
	f.mu.Unlock()
}

func (f *fakeReads) read(_ context.Context, a commit.Actor, path, query string) (int, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[path+"?"+query]++
	if !a.Can(commit.PermRead) || !a.CanRead(strings.SplitN(path, "?", 2)[0]) {
		return 403, []byte(`{"problems":[{"code":"E-PERM","message":"this user's group doesn't allow reading ` + path + `"}]}`)
	}
	d, ok := f.docs[path]
	if !ok {
		return 404, []byte(`{"problems":[{"code":"E-PATH"}]}`)
	}
	return 200, []byte(d)
}

type pushRig struct {
	b     *testbox.Box
	r     *commit.PushReg
	reads *fakeReads
	now   time.Time
}

func newPushRig(t *testing.T, b *testbox.Box) *pushRig {
	x := &pushRig{b: b, reads: newFakeReads(), now: time.Unix(1_800_000_000, 0)}
	x.r = b.Engine.EventHub().Push()
	x.r.Manual()
	x.r.SetReader(x.reads.read)
	x.r.SetClock(func() time.Time { return x.now })
	return x
}

func (x *pushRig) sock(t *testing.T, a commit.Actor) *commit.PushSock {
	t.Helper()
	s, why := x.b.Engine.EventHub().Open(a)
	if s == nil {
		t.Fatal(why)
	}
	t.Cleanup(s.Close)
	ps := x.r.Attach(s)
	t.Cleanup(ps.Close)
	return ps
}

func (x *pushRig) tick(d time.Duration) {
	x.now = x.now.Add(d)
	x.r.Tick()
}

// frames are what a socket has to send now, decoded.
func frames(t *testing.T, ps *commit.PushSock) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, b := range ps.Take() {
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatalf("a frame that is not JSON: %s", b)
		}
		out = append(out, m)
	}
	return out
}

func one(t *testing.T, ps *commit.PushSock, what string) map[string]any {
	t.Helper()
	fs := frames(t, ps)
	if len(fs) != 1 {
		t.Fatalf("%s: want one frame, got %d: %v", what, len(fs), fs)
	}
	return fs[0]
}

func statusDoc(packets ...int) string {
	var rows []string
	for i, p := range packets {
		rows = append(rows, fmt.Sprintf(`{"id":"r%d","status":{"packets":%d}}`, i, p))
	}
	return `{"rows":[` + strings.Join(rows, ",") + `]}`
}

// Each watched read is computed once a pass however many sockets, sessions and users of one group watch it: five
// subscriptions (two sessions of carol, one of dave, both in one group, two windows on one of carol's sockets) cost
// one read; an administrator, whose rights differ, costs a second. Controls: a different query is a read of its
// own, and each subscriber is sent the answer, so the count is of reads and not of subscribers going without.
func TestPushComputesEachReadOnceForEverySubscriber(t *testing.T) {
	x := newCredBox(t)
	addGroup(t, x.Box, F{"name": "watch", "path-rules": strs("/:read"), "login-channels": strs("ssh", "web")})
	addUser(t, x.Box, x.root, "carol", "watch", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	addUser(t, x.Box, x.root, "dave", "watch", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	rig := newPushRig(t, x.Box)
	rig.reads.set("/test/link", statusDoc(1, 2))
	session := func(user, src string) commit.Actor {
		a := x.Engine.ActorForSession(user)
		s, err := x.Engine.NewSessionWith(a, commit.SessionOptions{Via: "web", Source: src, Local: "192.0.2.1:443", Auth: "password", Declared: true, Interactive: true})
		if err != nil {
			t.Fatal(err)
		}
		a.Via, a.Session, a.Source = "web", s.ID, src
		return a
	}
	c1, c2, d1 := rig.sock(t, session("carol", "192.0.2.10")), rig.sock(t, session("carol", "2001:db8::10")), rig.sock(t, session("dave", "2001:db8::11"))
	admin := rig.sock(t, x.root)
	for i, ps := range []*commit.PushSock{c1, c2, d1, admin} {
		ps.Subscribe(commit.PushReq{ID: "a", Path: "/test/link", Query: "view=status", Every: 1})
		if i == 0 {
			ps.Subscribe(commit.PushReq{ID: "b", Path: "/test/link", Query: "view=status", Every: 5})
		}
	}
	rig.tick(0)
	if got := rig.reads.calls["/test/link?view=status"]; got != 2 {
		t.Fatalf("one pass: %d reads for one group's five subscriptions and an administrator's, want 2", got)
	}
	for name, ps := range map[string]*commit.PushSock{"carol's first": c1, "carol's second": c2, "dave's": d1, "the administrator's": admin} {
		fs := frames(t, ps)
		want := 1
		if ps == c1 {
			want = 2
		}
		if len(fs) != want {
			t.Fatalf("%s socket: %d frames, want %d: %v", name, len(fs), want, fs)
		}
		for _, f := range fs {
			if f["full"] == nil || f["n"] != json.Number("1") {
				t.Errorf("%s socket: want the whole answer as its first frame: %v", name, f)
			}
		}
	}
	// A second pass with nothing changed: one read again for the group, nothing sent.
	rig.tick(time.Second)
	if got := rig.reads.calls["/test/link?view=status"]; got != 4 {
		t.Errorf("the second pass: %d reads in all, want 4", got)
	}
	if fs := frames(t, c1); len(fs) != 0 {
		t.Errorf("an unchanged answer was sent: %v", fs)
	}
	// Control: another query is another read.
	d1.Subscribe(commit.PushReq{ID: "c", Path: "/test/link", Query: "fields=packets&view=status", Every: 1})
	rig.tick(time.Second)
	if got := rig.reads.calls["/test/link?fields=packets&view=status"]; got != 1 {
		t.Errorf("control: another query was read %d times, want 1", got)
	}
}

// Only what changed is sent, and the patch makes the new answer from the old; an unchanged answer sends nothing.
// The page's numbers run on without a gap.
func TestPushSendsOnlyWhatChanged(t *testing.T) {
	b := testbox.New(t)
	rig := newPushRig(t, b)
	ps := rig.sock(t, b.Session("alice"))
	rig.reads.set("/test/link", statusDoc(1, 2, 3))
	ps.Subscribe(commit.PushReq{ID: "s", Path: "/test/link", Query: "view=status"})
	rig.tick(0)
	f := one(t, ps, "the first")
	have, _ := commit.ParsePushDoc(mustJSON(t, f["full"]))
	rig.reads.set("/test/link", statusDoc(1, 7, 3))
	rig.tick(time.Second)
	f = one(t, ps, "a changed row")
	patch, _ := f["patch"].(map[string]any)
	if patch == nil || f["n"] != json.Number("2") {
		t.Fatalf("want a patch numbered 2: %v", f)
	}
	put := patch["rows"].(map[string]any)["put"].([]any)
	if len(put) != 1 || put[0].(map[string]any)["id"] != "r1" || patch["set"] != nil {
		t.Errorf("the patch holds more than the one changed row: %v", patch)
	}
	got := commit.ApplyPushPatch(have, patch)
	want, _ := commit.ParsePushDoc([]byte(statusDoc(1, 7, 3)))
	if !bytes.Equal(mustJSON(t, got), mustJSON(t, want)) {
		t.Errorf("the patch made %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}
	rig.tick(time.Second)
	if fs := frames(t, ps); len(fs) != 0 {
		t.Errorf("nothing changed, yet sent: %v", fs)
	}
	// A row gone and one added.
	rig.reads.set("/test/link", `{"rows":[{"id":"r0","status":{"packets":1}},{"id":"r2","status":{"packets":3}},{"id":"r9","status":{"packets":0}}]}`)
	rig.tick(time.Second)
	f = one(t, ps, "rows gone and added")
	got = commit.ApplyPushPatch(got, f["patch"].(map[string]any))
	want, _ = commit.ParsePushDoc([]byte(`{"rows":[{"id":"r0","status":{"packets":1}},{"id":"r2","status":{"packets":3}},{"id":"r9","status":{"packets":0}}]}`))
	if !bytes.Equal(mustJSON(t, got), mustJSON(t, want)) || f["n"] != json.Number("3") {
		t.Errorf("after the second patch: %s (n %v), want %s", mustJSON(t, got), f["n"], mustJSON(t, want))
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A watcher lives while someone watches: when the last subscriber goes, nothing more is read for it. Control: while
// one subscriber stays, it is read each pass.
func TestPushWatcherGoesWithItsLastSubscriber(t *testing.T) {
	b := testbox.New(t)
	rig := newPushRig(t, b)
	rig.reads.set("/test/link", statusDoc(1))
	s1, s2 := rig.sock(t, b.Session("alice")), rig.sock(t, b.Session("alice"))
	s1.Subscribe(commit.PushReq{ID: "x", Path: "/test/link"})
	s2.Subscribe(commit.PushReq{ID: "y", Path: "/test/link"})
	rig.tick(0)
	s1.Unsubscribe([]string{"x"})
	rig.tick(time.Second)
	if got := rig.reads.calls["/test/link?"]; got != 2 {
		t.Fatalf("control: with one subscriber left, %d reads in two passes, want 2", got)
	}
	s2.Close()
	if w, _, subs := rig.r.Stats(); w != 0 || subs != 0 {
		t.Fatalf("after the last went: %d watchers, %d subscriptions", w, subs)
	}
	for i := 0; i < 5; i++ {
		rig.tick(time.Second)
	}
	if got := rig.reads.calls["/test/link?"]; got != 2 {
		t.Errorf("read %d times after nobody watched, want still 2", got)
	}
}

// A page that reads slowly is never waited for: answers that come while it has not taken the last collapse into
// the newest, sent whole. Once it has caught up it is sent patches again (the control).
func TestPushSlowPageIsSentTheNewestWhole(t *testing.T) {
	b := testbox.New(t)
	rig := newPushRig(t, b)
	ps := rig.sock(t, b.Session("alice"))
	rig.reads.set("/test/link", statusDoc(1))
	ps.Subscribe(commit.PushReq{ID: "s", Path: "/test/link"})
	rig.tick(0)
	one(t, ps, "the first")
	for i := 2; i <= 40; i++ {
		rig.reads.set("/test/link", statusDoc(i))
		done := make(chan struct{})
		go func() { rig.tick(time.Second); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a pass waited for a page that does not read")
		}
	}
	f := one(t, ps, "after 39 changes untaken")
	if f["full"] == nil || !strings.Contains(string(mustJSON(t, f["full"])), `"packets":40`) {
		t.Fatalf("want the newest whole: %v", f)
	}
	if f["n"] != json.Number("2") {
		t.Errorf("the numbers: %v, want 2 (each frame sent is numbered, none skipped)", f["n"])
	}
	rig.reads.set("/test/link", statusDoc(41))
	rig.tick(time.Second)
	if f := one(t, ps, "caught up"); f["patch"] == nil {
		t.Errorf("control: a page that has caught up is sent a patch: %v", f)
	}
}

// A page that saw a gap in a subscription's numbers asks for it again and is sent the whole answer.
func TestPushResyncSendsTheWholeAnswer(t *testing.T) {
	b := testbox.New(t)
	rig := newPushRig(t, b)
	ps := rig.sock(t, b.Session("alice"))
	rig.reads.set("/test/link", statusDoc(1))
	ps.Subscribe(commit.PushReq{ID: "s", Path: "/test/link"})
	rig.tick(0)
	one(t, ps, "the first")
	if fs := frames(t, ps); len(fs) != 0 {
		t.Fatalf("control: nothing asked, nothing sent: %v", fs)
	}
	ps.Resync([]string{"s"})
	if f := one(t, ps, "a resync"); f["full"] == nil || f["n"] != json.Number("2") {
		t.Errorf("a resync: %v", f)
	}
}

// The caps: a socket holds at most 64 live reads and a session 128, and one past is refused with its code, not
// dropped quietly. Control: another session is not held to the first one's count.
func TestPushCaps(t *testing.T) {
	b := testbox.New(t)
	rig := newPushRig(t, b)
	a := b.Session("alice")
	s1, s2, s3 := rig.sock(t, a), rig.sock(t, a), rig.sock(t, a)
	for i := 0; i < commit.MaxPushSubsPerSocket; i++ {
		s1.Subscribe(commit.PushReq{ID: fmt.Sprint("s", i), Path: "/test/link", Query: fmt.Sprint("n=", i)})
	}
	if fs := frames(t, s1); len(fs) != 0 {
		t.Fatalf("refusals within the cap: %v", fs)
	}
	// The socket's own cap, while the session is far from its own.
	s1.Subscribe(commit.PushReq{ID: "over", Path: "/test/link"})
	if f := one(t, s1, "one past the socket's cap"); f["ended"] != true || !strings.Contains(string(mustJSON(t, f)), "E-EVENTS-3") || !strings.Contains(string(mustJSON(t, f)), "page's socket") {
		t.Errorf("one past the socket's cap: %v", f)
	}
	for i := 0; i < commit.MaxPushSubsPerSocket; i++ {
		s2.Subscribe(commit.PushReq{ID: fmt.Sprint("s", i), Path: "/test/link", Query: fmt.Sprint("n=", i)})
	}
	if fs := frames(t, s2); len(fs) != 0 {
		t.Fatalf("control: a second socket of the session within its own cap was refused: %v", fs)
	}
	s3.Subscribe(commit.PushReq{ID: "over", Path: "/test/link"})
	if f := one(t, s3, "one past the session's cap"); f["ended"] != true || !strings.Contains(string(mustJSON(t, f)), "E-EVENTS-3") || !strings.Contains(string(mustJSON(t, f)), "session already") {
		t.Errorf("one past the session's cap: %v", f)
	}
	other := rig.sock(t, b.Session("alice"))
	other.Subscribe(commit.PushReq{ID: "ok", Path: "/test/link"})
	if fs := frames(t, other); len(fs) != 0 {
		t.Errorf("control: another session's first was refused: %v", fs)
	}
}

// A commit that takes a path from a group ends its members' subscriptions to it with the read's refusal, within the
// next pass; their subscription to a path the group still reads goes on, and an administrator's to the same path
// goes on (the controls). The rights are read from the running config, so nothing about the page decides it.
func TestPushSubscriptionEndsWhenItsRightsGo(t *testing.T) {
	x := newCredBox(t)
	gid := addGroup(t, x.Box, F{"name": "watch", "path-rules": strs("/:read", "/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "web")})
	addUser(t, x.Box, x.root, "carol", "watch", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	carol := x.Engine.ActorForSession("carol")
	s, err := x.Engine.NewSessionWith(carol, commit.SessionOptions{Via: "web", Source: "2001:db8::9", Local: "[2001:db8::1]:443", Auth: "password", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	carol.Via, carol.Session, carol.Source = "web", s.ID, "2001:db8::9"
	rig := newPushRig(t, x.Box)
	rig.reads.set(system.HealthPath, `{"rows":[{"id":"h1"}]}`)
	rig.reads.set("/test/link", statusDoc(1))
	pc, pa := rig.sock(t, carol), rig.sock(t, x.root)
	pc.Subscribe(commit.PushReq{ID: "h", Path: system.HealthPath})
	pc.Subscribe(commit.PushReq{ID: "l", Path: "/test/link"})
	pa.Subscribe(commit.PushReq{ID: "h", Path: system.HealthPath})
	rig.tick(0)
	if fs := frames(t, pc); len(fs) != 2 || fs[0]["full"] == nil || fs[1]["full"] == nil {
		t.Fatalf("control: before the commit carol reads both: %v", fs)
	}
	one(t, pa, "the administrator's first")
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.GroupPath, gid, F{"path-rules": strs("/:read", "/system:!read", "/test/link:read,write")})
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1"} })
	rig.reads.set(system.HealthPath, `{"rows":[{"id":"h1"},{"id":"h2"}]}`)
	rig.tick(time.Second)
	fs := frames(t, pc)
	var ended, health map[string]any
	for _, f := range fs {
		if f["id"] == "h" {
			ended = f
			if f["full"] != nil || f["patch"] != nil {
				health = f
			}
		}
	}
	if health != nil {
		t.Fatalf("carol was sent the health view after her group lost it: %v", health)
	}
	if ended == nil || ended["ended"] != true || !strings.Contains(string(mustJSON(t, ended)), `"status":403`) {
		t.Fatalf("carol's health subscription: want it ended with the read's 403, got %v", fs)
	}
	if f := one(t, pa, "the administrator's after the commit"); f["patch"] == nil {
		t.Errorf("control: the administrator's subscription goes on: %v", f)
	}
	rig.reads.set("/test/link", statusDoc(2))
	rig.tick(time.Second)
	if f := one(t, pc, "carol's link after the commit"); f["id"] != "l" || f["patch"] == nil {
		t.Errorf("control: carol's subscription to a path her group still reads goes on: %v", f)
	}
	// A read-only user cannot subscribe to a path it cannot read: refused at once, by the read.
	pc.Subscribe(commit.PushReq{ID: "h2", Path: system.HealthPath})
	rig.tick(time.Second)
	if f := one(t, pc, "a new subscription to a hidden path"); f["ended"] != true || !strings.Contains(string(mustJSON(t, f)), `"status":403`) {
		t.Errorf("a subscription to a hidden path: %v", f)
	}
}

// The log tail: one follow of logd for every subscriber of one filter; a container's lines are left out for a
// subscriber without backup-secrets and counted, as the REST read leaves them out; a burst past a batch is cut to
// its newest lines and the rest counted as skipped, never dropped quietly. Controls: the administrator is sent the
// container's line, and a second filter is a second follow.
func TestPushLogTailSharesOneFollow(t *testing.T) {
	x := newCredBox(t)
	addGroup(t, x.Box, F{"name": "watch", "path-rules": strs("/:read"), "login-channels": strs("ssh", "web")})
	addUser(t, x.Box, x.root, "carol", "watch", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	carol := x.Engine.ActorForSession("carol")
	s, err := x.Engine.NewSessionWith(carol, commit.SessionOptions{Via: "web", Source: "192.0.2.9", Local: "192.0.2.1:443", Auth: "password", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	carol.Via, carol.Session, carol.Source = "web", s.ID, "192.0.2.9"
	rig := newPushRig(t, x.Box)
	rig.reads.set("/log", `{"rows":[]}`)
	type follower struct {
		f    logd.Filter
		each func(logd.Entry)
	}
	var mu sync.Mutex
	var follows []follower
	rig.r.SetFollow(func(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error {
		mu.Lock()
		follows = append(follows, follower{f, each})
		mu.Unlock()
		<-ctx.Done()
		return nil
	})
	pc, pa := rig.sock(t, carol), rig.sock(t, x.root)
	req := commit.PushReq{ID: "t", Kind: "log", Path: "/log", Query: "topic=firewall%2Ccontainer", Filter: logd.Filter{Topics: []string{"firewall", "container"}}}
	pc.Subscribe(req)
	pa.Subscribe(req)
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(follows)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(follows) != 1 {
		t.Fatalf("%d follows for one filter, want 1", len(follows))
	}
	each := follows[0].each
	mu.Unlock()
	for _, ps := range []*commit.PushSock{pc, pa} {
		if f := one(t, ps, "the follow's start"); f["live"] != true {
			t.Fatalf("want the live notice first: %v", f)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	each(logd.Entry{ID: 10, Time: now, Topic: "firewall", Message: "a dropped packet from 192.0.2.7"})
	each(logd.Entry{ID: 11, Time: now, Topic: "container", Message: "a container's own output"})
	each(logd.Entry{ID: 12, Time: now, Topic: "firewall", Message: "a dropped packet from 2001:db8::7"})
	rig.tick(0)
	fc, fa := one(t, pc, "carol's lines"), one(t, pa, "the administrator's lines")
	if rows := fc["rows"].([]any); len(rows) != 2 || fc["withheld"] != json.Number("1") || strings.Contains(string(mustJSON(t, fc)), "container's own") {
		t.Errorf("carol: want the two firewall lines and one withheld: %v", fc)
	}
	if rows := fa["rows"].([]any); len(rows) != 3 || fa["withheld"] != nil {
		t.Errorf("control: the administrator is sent all three: %v", fa)
	}
	// A burst: 1,200 lines between batches.
	for i := 0; i < 1200; i++ {
		each(logd.Entry{ID: uint64(100 + i), Time: now, Topic: "firewall", Message: "burst"})
	}
	rig.tick(0)
	fa = one(t, pa, "after a burst")
	rows := fa["rows"].([]any)
	last := rows[len(rows)-1].(map[string]any)["id"]
	if len(rows) != 500 || fa["skipped"] != json.Number("700") || last != "1299" {
		t.Errorf("a burst of 1200: %d lines (the last %v), skipped %v; want the newest 500 and 700 skipped", len(rows), last, fa["skipped"])
	}
	// Control: another filter is another follow.
	pa.Subscribe(commit.PushReq{ID: "u", Kind: "log", Path: "/log", Query: "topic=system", Filter: logd.Filter{Topics: []string{"system"}}})
	time.Sleep(100 * time.Millisecond)
	if _, nf, _ := rig.r.Stats(); nf != 2 {
		t.Errorf("control: two filters, %d follows", nf)
	}
	pc.Close()
	pa.Close()
	if _, nf, _ := rig.r.Stats(); nf != 0 {
		t.Errorf("%d follows left after every subscriber went", nf)
	}
}
