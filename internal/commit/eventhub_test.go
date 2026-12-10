package commit_test

import (
	"fmt"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// pull reads the next message of a socket, or fails after a second.
func pull(t *testing.T, s *commit.HubSock) commit.HubMessage {
	t.Helper()
	select {
	case m, ok := <-s.C:
		if !ok {
			t.Fatal("the socket's queue is closed")
		}
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("no message came")
	}
	return commit.HubMessage{}
}

// pullType skips messages until one of the type comes.
func pullType(t *testing.T, s *commit.HubSock, typ string) commit.HubMessage {
	t.Helper()
	for i := 0; i < 50; i++ {
		if m := pull(t, s); m.Type == typ {
			return m
		}
	}
	t.Fatalf("no %s message", typ)
	return commit.HubMessage{}
}

// none is whether nothing is queued for a socket after what is in flight has settled.
func none(s *commit.HubSock) bool {
	time.Sleep(100 * time.Millisecond)
	return len(s.C) == 0
}

// settle waits until the hub has handled everything published so far: it publishes a marker and waits for a
// socket to be sent it, as the hub takes events one at a time.
func settle(t *testing.T, b *testbox.Box, s *commit.HubSock) {
	t.Helper()
	b.Engine.Publish("marker.settle", "x")
	for i := 0; i < 50; i++ {
		if m := pull(t, s); m.Type == "event" && m.Body["kind"] == "marker.settle" {
			return
		}
	}
	t.Fatal("the marker never came")
}

func TestHubHelloCarriesInstanceAndSeq(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	m := h.Hello()
	if m.Type != "hello" || m.Body["instance"] != h.Instance() || m.Body["instance"] == "" {
		t.Fatalf("%+v", m)
	}
	if _, ok := m.Body["seq"].(int64); !ok {
		t.Errorf("seq: %#v", m.Body["seq"])
	}
	if b.Engine.EventHub() != h {
		t.Error("a second call made another hub")
	}
}

// An alarm reaches a reader who may see the health view, and not one whose path rules hide it.
func TestHubAlarmReachesOnlyWhoMaySeeIt(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	see := testbox.Admin("alice")
	hidden := testbox.Admin("bob")
	hidden.Allow = func(path, _ string) bool { return path != system.HealthPath }
	sSee, _ := h.Open(see)
	sHid, _ := h.Open(hidden)
	defer sSee.Close()
	defer sHid.Close()
	b.Engine.RaiseAlarm("commit-log", "test")
	m := pullType(t, sSee, "alarm")
	if m.Body["op"] != "raised" || m.Seq == 0 {
		t.Errorf("%+v", m)
	}
	if !none(sHid) {
		t.Error("a user whose rules hide the health view was sent an alarm")
	}
}

// The alarm a message carries has the severity it reads as: the registry's for a raise that did not say, warning
// for an undeclared kind (A-5240), so the page never has to guess. Controls: registry Error and Critical stay.
func TestHubAlarmCarriesItsEffectiveSeverity(t *testing.T) {
	b := testbox.New(t)
	s, _ := b.Engine.EventHub().Open(testbox.Admin("alice"))
	defer s.Close()
	for kind, want := range map[string]string{"ntp-no-source": "warning", "ntp-not-running": "error", "commit-log": "critical", "zz-undeclared": "warning"} {
		b.Engine.RaiseAlarm(kind, "test")
		m := pullType(t, s, "alarm")
		if al, _ := m.Body["alarm"].(commit.Alarm); al.Kind != kind || al.Severity != want {
			t.Errorf("%s: want %s, got %+v", kind, want, al)
		}
	}
}

// An acknowledgement, and its undoing, reach the pages too, so every top bar's count follows at once (A-4372);
// the user whose path rules hide the health view is told of neither (the control).
func TestHubAlarmAcknowledgedReachesReaders(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	see := testbox.Admin("alice")
	hidden := testbox.Admin("bob")
	hidden.Allow = func(path, _ string) bool { return path != system.HealthPath }
	sSee, _ := h.Open(see)
	sHid, _ := h.Open(hidden)
	defer sSee.Close()
	defer sHid.Close()
	b.Engine.RaiseAlarm("commit-log", "test")
	pullType(t, sSee, "alarm")
	if _, err := b.Engine.Acknowledge(see, "commit-log", "seen"); err != nil {
		t.Fatal(err)
	}
	m := pullType(t, sSee, "alarm")
	al, _ := m.Body["alarm"].(commit.Alarm)
	if m.Body["op"] != "acknowledged" || al.Kind != "commit-log" || al.Ack == nil || al.Ack.User != "alice" {
		t.Errorf("acknowledged: %+v", m)
	}
	if _, err := b.Engine.Unacknowledge(see, "commit-log"); err != nil {
		t.Fatal(err)
	}
	if m := pullType(t, sSee, "alarm"); m.Body["op"] != "unacknowledged" {
		t.Errorf("unacknowledged: %+v", m)
	}
	if !none(sHid) {
		t.Error("a user whose rules hide the health view was told of an acknowledgement")
	}
}

// A candidate change reaches its owner and no one else, even another administrator.
func TestHubCandidateReachesItsUserOnly(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	b.Base(alice)
	h = b.Engine.EventHub()
	// What the base commit published reaches a socket the hub is handed it for, whenever it gets to it: wait
	// until it has, before the sockets under test are opened.
	if s0, _ := h.Open(alice); s0 != nil {
		settle(t, b, s0)
		s0.Close()
	}
	sa, _ := h.Open(alice)
	sb, _ := h.Open(bob)
	defer sa.Close()
	defer sb.Close()
	cand := b.Candidate(alice)
	m := pullType(t, sa, "candidate")
	if m.Body["op"] != "created" || m.Body["id"] != cand {
		t.Errorf("%+v", m)
	}
	// A change of the candidate: staged, with how many it holds and who made it.
	b.Set(alice, cand, fake.Link.Path, "wan0", testbox.F{"mtu": testbox.Num(1400)})
	m = pullType(t, sa, "candidate")
	if m.Body["op"] != "staged" || m.Body["pending"] != 1 {
		t.Errorf("a change: %+v", m)
	}
	for _, m := range drainAll(sb) {
		if m.Type == "candidate" {
			t.Error("another user was sent the candidate's change")
		}
	}
}

func drainAll(s *commit.HubSock) []commit.HubMessage {
	time.Sleep(100 * time.Millisecond)
	var out []commit.HubMessage
	for {
		select {
		case m := <-s.C:
			out = append(out, m)
		default:
			return out
		}
	}
}

func TestHubResumeReplaysOrGaps(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	first, _ := h.Open(testbox.Admin("alice"))
	for i := 0; i < 5; i++ {
		b.Engine.Publish("custom.thing", fmt.Sprint(i))
	}
	var last int64
	for i := 0; i < 5; i++ {
		last = pullType(t, first, "event").Seq
	}
	first.Close()
	b.Engine.Publish("custom.thing", "after")
	time.Sleep(100 * time.Millisecond)

	again, _ := h.Open(testbox.Admin("alice"))
	defer again.Close()
	again.Resume(h.Instance(), last)
	m := pull(t, again)
	if m.Type != "event" || m.Body["detail"] != "after" || m.Seq != last+1 {
		t.Fatalf("a resume within the ring: %+v", m)
	}
	// Another core's instance, and a seq the core has not reached: both are a gap.
	for _, c := range []struct {
		inst  string
		after int64
	}{{"another-core", last}, {h.Instance(), last + 1000}} {
		s, _ := h.Open(testbox.Admin("alice"))
		s.Resume(c.inst, c.after)
		if g := pull(t, s); g.Type != "gap" || g.Body["missed"] != -1 {
			t.Errorf("%+v: %+v", c, g)
		}
		s.Close()
	}
}

// A resume older than the ring holds is a gap.
func TestHubResumeOutsideTheRingGaps(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	for i := 0; i < 1100; i++ {
		b.Engine.Publish("custom.thing", "x")
	}
	time.Sleep(300 * time.Millisecond)
	s, _ := h.Open(testbox.Admin("alice"))
	defer s.Close()
	s.Resume(h.Instance(), 3)
	if g := pull(t, s); g.Type != "gap" {
		t.Fatalf("%+v", g)
	}
}

// A socket that stops reading gets a gap, and a commit does not wait for it.
func TestHubStuckSocketGetsAGapAndNoCommitWaits(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	stuck, _ := h.Open(testbox.Admin("alice"))
	defer stuck.Close()
	b.Base(testbox.Admin("alice"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		a := testbox.Admin("alice")
		for i := 0; i < 400; i++ {
			b.Engine.Publish("custom.thing", "x")
		}
		setMTU(t, b, a, 1400)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a commit waited for a socket that was not reading")
	}
	time.Sleep(200 * time.Millisecond)
	gap := false
	for _, m := range drainAll(stuck) {
		gap = gap || m.Type == "gap"
	}
	if !gap {
		t.Error("the stuck socket was not told of a gap")
	}
}

func TestHubLimits(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	a := b.Session("alice")
	var socks []*commit.HubSock
	for i := 0; i < commit.MaxSocketsPerSession; i++ {
		s, why := h.Open(a)
		if s == nil {
			t.Fatalf("socket %d refused: %s", i, why)
		}
		socks = append(socks, s)
	}
	if s, why := h.Open(a); s != nil || why == "" {
		t.Fatal("the fifth socket of a session was let in")
	}
	// Control: another session is not held to this one's count.
	other := b.Session("alice")
	s, why := h.Open(other)
	if s == nil {
		t.Fatalf("another session refused: %s", why)
	}
	s.Close()
	socks[0].Close()
	if s, _ := h.Open(a); s == nil {
		t.Error("a closed socket still counted")
	} else {
		s.Close()
	}
	for _, s := range socks[1:] {
		s.Close()
	}
}

// While a session holds safe mode its socket holds the guard, as the CLI's attach does: the guard's grace
// starts when the last socket of the session goes.
func TestHubSocketHoldsTheGuardUntilTheLastGoes(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	s1, _ := h.Open(a)
	s2, _ := h.Open(a)
	settle(t, b, s2) // the safe-mode event is handled now, not after the clock moves
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("an open socket should hold the guard")
	}
	s1.Detach() // stopped answering pings
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("a second socket should keep the guard attached")
	}
	s2.Detach()
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the grace starts when the last socket goes")
	}
	b.Clock.Advance(2 * time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("with no socket left, the guard should revert after the grace")
	}
	s1.Close()
	s2.Close()
}

// A socket opened before safe mode goes on is attached when it does.
func TestHubSocketOpenBeforeSafeModeIsAttachedWhenItGoesOn(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	a := b.Session("alice")
	b.Base(a)
	s, _ := h.Open(a)
	defer s.Close()
	on(t, b, a)
	pullType(t, s, "safe-mode")
	settle(t, b, s)
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the socket opened first did not hold the guard")
	}
	s.Detach()
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("control: the guard stayed after the socket let go")
	}
}

// The session code publishes who and why in the detail: the message reaches that session only, with the
// reason, and the same user's other session gets nothing (the control).
func TestHubSessionEndReachesThatSessionOnly(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	one, two := b.Session("alice"), b.Session("alice")
	s1, _ := h.Open(one)
	s2, _ := h.Open(two)
	defer s1.Close()
	defer s2.Close()
	b.Engine.Publish("session.end", "user=alice session="+one.Session+" reason=idle for too long")
	m := pullType(t, s1, "session")
	if m.Body["op"] != "ended" || m.Body["reason"] != "idle for too long" {
		t.Errorf("%+v", m)
	}
	for _, m := range drainAll(s2) {
		if m.Type == "session" {
			t.Error("another session of the same user was told")
		}
	}
}

// A-3998: an open socket follows a commit that narrows its user's rights. carol, in a group that
// reads everything, is sent an alarm; a commit takes /system/health away from her group's rules, and the next
// alarm is not sent to her socket, while it is to an administrator's (the control). Her token's socket follows
// the same commit. The token's source is IPv6, her session's IPv4.
func TestHubSocketFollowsANarrowedGroup(t *testing.T) {
	x := newCredBox(t)
	gid := addGroup(t, x.Box, F{"name": "watch", "path-rules": strs("/:read", "/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	addUser(t, x.Box, x.root, "carol", "watch", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	carol := x.Engine.ActorForSession("carol")
	s, err := x.Engine.NewSessionWith(carol, commit.SessionOptions{Via: "ssh", Source: "192.0.2.9", Local: "192.0.2.1:22", Auth: "password", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	carol.Via, carol.Session, carol.Source = "ssh", s.ID, "192.0.2.9"
	tok := x.p5Token("cw", "carol", "2001:db8::9", strs("/:read"))
	h := x.Engine.EventHub()
	sc, _ := h.Open(carol)
	st, _ := h.Open(tok)
	sa, _ := h.Open(x.root)
	defer sc.Close()
	defer st.Close()
	defer sa.Close()
	x.Engine.RaiseAlarm("commit-log", "first")
	for name, sock := range map[string]*commit.HubSock{"carol": sc, "her token": st} {
		if m := pullType(t, sock, "alarm"); m.Body["op"] != "raised" {
			t.Fatalf("control: %s before the commit: %+v", name, m)
		}
	}
	pullType(t, sa, "alarm")
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.GroupPath, gid, F{"path-rules": strs("/:read", "/system:!read", "/test/link:read,write")})
	x.Set(x.root, c, system.TokenPath, "cw", F{"scope": strs("/test:read")})
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1", "W-TOKEN-1", "W-TOKEN-2"} })
	x.Engine.RaiseAlarm("clock-unsynced", "second")
	pullType(t, sa, "alarm")
	for name, sock := range map[string]*commit.HubSock{"carol": sc, "her token": st} {
		for len(sock.C) > 0 {
			if m := <-sock.C; m.Type == "alarm" {
				t.Errorf("%s was sent an alarm after her group lost the health view: %+v", name, m)
			}
		}
	}
}

// A-4076: an event about no path in particular goes to the actors that may read what it is about,
// not to every socket with read. The DHCP client's event holds the interface and what its lease gave (an
// IPv4 and an IPv6 address here), a PPP session's its name, a repair its first operation. Controls: an actor
// that reads everything is sent each, one that reads all but the client paths is sent the repair and not the
// client's events, and an event that names its path reaches the actor held to that path.
func TestHubPathlessEventsNeedWhatTheyAreAbout(t *testing.T) {
	b := testbox.New(t)
	h := b.Engine.EventHub()
	reads := func(deny ...string) func(string, string) bool {
		return func(path, _ string) bool {
			for _, d := range deny {
				if path == d || len(path) > len(d) && path[:len(d)+1] == d+"/" {
					return false
				}
			}
			return true
		}
	}
	full := testbox.Admin("alice")
	narrow := testbox.Admin("bob")
	narrow.Allow = func(path, _ string) bool { return path == "/system/user" || path == system.UserPath+"/x" }
	noClients := testbox.Admin("carol")
	noClients.Allow = reads("/ip/dhcp-client", "/interface/pppoe-client")
	sFull, _ := h.Open(full)
	sNarrow, _ := h.Open(narrow)
	sNoClients, _ := h.Open(noClients)
	defer sFull.Close()
	defer sNarrow.Close()
	defer sNoClients.Close()

	b.Engine.Publish("dhcp-client.bound", "wan0 address=192.0.2.7/24 prefix=2001:db8:1::/56")
	b.Engine.Publish("ppp.session.down", "wan1: peer closed 2001:db8::1")
	b.Engine.Publish("drift.repair", "set mtu 1400")
	b.Engine.PublishEvent(commit.Event{Kind: "commit.reverted", Detail: "apply: bind 2001:db8::5 failed"})
	b.Engine.PublishEvent(commit.Event{Kind: "user.note", Path: system.UserPath})
	b.Engine.PublishEvent(commit.Event{Kind: "zz.marker", Path: system.UserPath})
	// Every socket is sent the marker, which names a path all three read, so what came before it is all there is.
	kinds := func(s *commit.HubSock) map[string]commit.HubMessage {
		out := map[string]commit.HubMessage{}
		for i := 0; i < 50; i++ {
			m := pull(t, s)
			k, _ := m.Body["kind"].(string)
			if m.Type == "commit" {
				k = "commit"
			}
			if k == "zz.marker" {
				return out
			}
			out[k] = m
		}
		t.Fatal("no marker")
		return nil
	}
	// The full reader got all of them, with the detail (the control: the events were sent at all).
	gotFull := kinds(sFull)
	for _, k := range []string{"dhcp-client.bound", "ppp.session.down", "drift.repair", "user.note", "commit"} {
		if _, ok := gotFull[k]; !ok {
			t.Errorf("control: the reader of everything was not sent %s", k)
		}
	}
	if gotFull["commit"].Body["detail"] == nil {
		t.Error("control: the reader of everything lost the detail of a commit's outcome")
	}
	// Held to the users path: only what names it, and a commit's outcome without its reason.
	gotNarrow := kinds(sNarrow)
	for k := range gotNarrow {
		if k != "user.note" && k != "commit" {
			t.Errorf("an actor held to the users path was sent %s", k)
		}
	}
	if _, ok := gotNarrow["user.note"]; !ok {
		t.Error("control: an event that names its path did not reach the actor held to it")
	}
	if m, ok := gotNarrow["commit"]; !ok || m.Body["detail"] != nil {
		t.Errorf("the outcome of a commit: %v %v", ok, m.Body)
	}
	// Reads all but the client paths.
	gotNo := kinds(sNoClients)
	if _, ok := gotNo["drift.repair"]; !ok {
		t.Error("control: the repair did not reach the reader of everything else")
	}
	for _, k := range []string{"dhcp-client.bound", "ppp.session.down"} {
		if _, ok := gotNo[k]; ok {
			t.Errorf("an actor that may not read the client paths was sent %s", k)
		}
	}
}
