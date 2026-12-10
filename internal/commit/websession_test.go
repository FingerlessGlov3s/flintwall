package commit_test

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

type webBox struct {
	*testbox.Box
	pw   string
	root commit.Actor
}

func newWebBox(t *testing.T) *webBox {
	t.Helper()
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService), &fwschema.Alias}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	withLogins(b)
	b.Restart()
	root := testbox.Admin("root")
	w := &webBox{Box: b, pw: newPassword(t), root: root}
	addUser(t, b, root, "alice", "full", w.pw, "2001:db8::/32", "192.0.2.0/24")
	addUser(t, b, root, "rita", "read", w.pw, "2001:db8::/32", "192.0.2.0/24")
	return w
}

func (w *webBox) setWeb(path string, f testbox.F) {
	w.T.Helper()
	c := w.Candidate(w.root)
	if !w.Set(w.root, c, path, schema.SingletonID, f) {
		w.T.Fatalf("set %s %v", path, f)
	}
	w.MustApply(w.root, c)
}

func (w *webBox) login(name, pw, src string) (commit.WebLoginResult, error) {
	return w.Engine.WebLogin(commit.WebLoginRequest{Name: name, Password: pw, Source: src, Local: "192.0.2.1:443"})
}

// A web login (A-1560): the core checks the password, and a good one gets a token and a session
// whose channel, source and method are the record's. Each refusal looks the same to the caller and
// has a good login beside it as its control. The reason is in the audit log.
func TestWebLogin(t *testing.T) {
	w := newWebBox(t)
	for _, src := range []string{"192.0.2.10", "2001:db8:1::5", "::ffff:192.0.2.10"} {
		res, err := w.login("alice", w.pw, src)
		if err != nil || res.Token == "" || res.CSRF == "" {
			t.Fatalf("good login from %s: %v", src, err)
		}
		v, ok := w.Engine.WebSessionByToken(res.Token)
		if !ok || v.User != "alice" {
			t.Fatalf("no session for the token (%s)", src)
		}
		s, _ := w.Engine.SessionInfo(v.ID)
		want := src
		if src == "::ffff:192.0.2.10" {
			want = "192.0.2.10"
		}
		if s.Via != "web" || s.Source != want || s.Auth != "password" || !s.Recorded {
			t.Errorf("session %+v", s)
		}
	}
	deny := []struct{ what, name, pw, src string }{
		{"wrong password", "alice", "nope", "192.0.2.10"},
		{"unknown user", "nobody", w.pw, "192.0.2.10"},
		{"a group without the web channel", "rita", w.pw, "192.0.2.10"},
		{"a source outside the user's allowed-address", "alice", w.pw, "198.51.100.7"},
		{"an IPv6 source outside it", "alice", w.pw, "2001:db9::1"},
		{"no usable source", "alice", w.pw, "not-an-address"},
		{"root", "root", w.pw, "192.0.2.10"},
	}
	for _, d := range deny {
		res, err := w.login(d.name, d.pw, d.src)
		if !errors.Is(err, commit.ErrWebLogin) || res.Token != "" {
			t.Errorf("%s: %v %+v", d.what, err, res)
		}
	}
	// Every refusal is in the audit log with its reason, and the caller learned none of them.
	n := 0
	for _, e := range w.Audit() {
		if e.Event == "login" && e.Result == "failed" && e.Via == "web" && e.Detail != "" {
			n++
		}
	}
	if n != len(deny) {
		t.Errorf("%d refusals audited, want %d", n, len(deny))
	}
	if !w.HasAudit("session.start") {
		t.Error("no session.start in the audit log")
	}
}

// allowed-from narrows the core's login check as it narrows the firewall row: a prefix, an
// IPv4-mapped one as IPv4, an alias by what it holds now, and an alias that holds nothing lets nobody
// in. A source in it is the control for each.
func TestWebLoginFollowsAllowedFrom(t *testing.T) {
	w := newWebBox(t)
	held := map[string]map[netip.Addr]bool{"admins": {netip.MustParseAddr("192.0.2.10"): true}, "empty": {}}
	w.Options.SourceAliasHas = func(_ *schema.Config, name string, a netip.Addr) bool { return held[name][a] }
	w.Restart()
	for _, n := range []string{"admins", "empty"} {
		c := w.Candidate(w.root)
		w.Add(w.root, c, fwschema.AliasPath, testbox.F{"name": n, "type": "network"})
		w.MustApply(w.root, c)
	}
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"192.0.2.0/25", "2001:db8:1::/48"}})
	for src, want := range map[string]bool{"192.0.2.10": true, "192.0.2.200": false, "2001:db8:1::9": true, "2001:db8:2::9": false, "::ffff:192.0.2.10": true, "::ffff:192.0.2.200": false} {
		_, err := w.login("alice", w.pw, src)
		if (err == nil) != want {
			t.Errorf("%s: allowed %v, got err %v", src, want, err)
		}
	}
	// An alias: the source the alias holds is let in, one it doesn't hold is not, and an alias that
	// holds nothing lets nobody in.
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"admins"}})
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Errorf("a source the alias holds: %v", err)
	}
	if _, err := w.login("alice", w.pw, "192.0.2.11"); err == nil {
		t.Error("a source the alias doesn't hold got in")
	}
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"empty"}})
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err == nil {
		t.Error("an alias holding nothing let a login in")
	}
	// An alias with no way to read it holds nothing: a login is refused, not let in.
	w.Options.SourceAliasHas = nil
	w.Restart()
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"admins"}})
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err == nil {
		t.Error("an alias that can't be read let a login in")
	}
	// ::ffff:192.0.2.0/121 is the IPv4 192.0.2.0/25.
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"::ffff:192.0.2.0/121"}})
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Errorf("mapped prefix, IPv4 source: %v", err)
	}
	if _, err := w.login("alice", w.pw, "192.0.2.200"); err == nil {
		t.Error("mapped prefix let a source outside it in")
	}
}

// The web service being off refuses logins; max-sessions caps the web sessions and a session ended
// makes room.
func TestWebLoginServiceStateAndMaxSessions(t *testing.T) {
	w := newWebBox(t)
	w.setWeb(system.WebServicePath, testbox.F{"max-sessions": testbox.Num(2)})
	r1, err := w.login("alice", w.pw, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.login("alice", w.pw, "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	// Full: said as full, after the password was right (A-4353); a wrong password with the table full is the same
	// refusal as ever, so a full table is never learnt without the password (the control), on either family.
	if _, err := w.login("alice", w.pw, "192.0.2.12"); !errors.Is(err, commit.ErrWebFull) {
		t.Errorf("a third web session with max-sessions=2: %v, want ErrWebFull", err)
	}
	if _, err := w.login("alice", w.pw, "2001:db8::12"); !errors.Is(err, commit.ErrWebFull) {
		t.Errorf("the same over IPv6: %v", err)
	}
	if _, err := w.login("alice", "not the password", "2001:db8::13"); !errors.Is(err, commit.ErrWebLogin) {
		t.Errorf("a wrong password with the table full: %v, want ErrWebLogin", err)
	}
	if _, err := w.login("nobody", w.pw, "192.0.2.13"); !errors.Is(err, commit.ErrWebLogin) {
		t.Errorf("an unknown user with the table full: %v, want ErrWebLogin", err)
	}
	w.Engine.WebLogout(r1.Token)
	if _, ok := w.Engine.WebSessionByToken(r1.Token); ok {
		t.Error("the token works after logout")
	}
	if _, err := w.login("alice", w.pw, "192.0.2.12"); err != nil {
		t.Errorf("no room after a logout: %v", err)
	}
	w.setWeb(system.WebServicePath, testbox.F{"disabled": true})
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err == nil {
		t.Error("a login with the web service off")
	}
}

// Tokens are looked up by their hash: a token the core did not make finds nothing, however close.
func TestWebTokenLookup(t *testing.T) {
	w := newWebBox(t)
	res, _ := w.login("alice", w.pw, "192.0.2.10")
	if _, ok := w.Engine.WebSessionByToken(res.Token); !ok {
		t.Fatal("the real token finds nothing")
	}
	for _, bad := range []string{"", "x", res.Token + "x", res.Token[:len(res.Token)-1], res.CSRF} {
		if _, ok := w.Engine.WebSessionByToken(bad); ok {
			t.Errorf("token %q found a session", bad)
		}
	}
	// The session id is not a token.
	v, _ := w.Engine.WebSessionByToken(res.Token)
	if _, ok := w.Engine.WebSessionByToken(v.ID); ok {
		t.Error("a session id works as a token")
	}
	// Killing the session revokes the token at once.
	if err := w.Engine.KillSession(w.root, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.Engine.WebSessionByToken(res.Token); ok {
		t.Error("the token works after the session was killed")
	}
}

// Idle and lifetime (A-1532), on a fake clock: a session with no request of the user's goes at the
// user's inactivity-timeout, a user's request resets it, background requests do not, and the lifetime
// ends an active session too. Each end is audited with its reason.
func TestWebIdleAndLifetime(t *testing.T) {
	w := newWebBox(t)
	w.setWeb(system.WebServicePath, testbox.F{"session-lifetime": "30m"})
	live := func(tok string) bool { _, ok := w.Engine.WebSessionByToken(tok); return ok }
	tick := func() { w.Engine.Tick(t.Context()) }

	// Idle: the default inactivity-timeout is 10m. A touch (a user request) resets it; waiting does not.
	a, _ := w.login("alice", w.pw, "192.0.2.10")
	va, _ := w.Engine.WebSessionByToken(a.Token)
	w.Clock.Advance(9 * time.Minute)
	tick()
	if !live(a.Token) {
		t.Fatal("ended before the idle limit")
	}
	w.Engine.Touch(va.ID) // a request the user made
	w.Clock.Advance(9 * time.Minute)
	tick()
	if !live(a.Token) {
		t.Fatal("a user's request did not reset the idle timer")
	}
	// Background requests are not Touch'd (the API skips them), so the clock runs out.
	w.Clock.Advance(2 * time.Minute)
	tick()
	if live(a.Token) {
		t.Error("an idle session was kept")
	}
	// Lifetime: a session kept active the whole time still ends at the lifetime.
	b, _ := w.login("alice", w.pw, "192.0.2.10")
	vb, _ := w.Engine.WebSessionByToken(b.Token)
	for i := 0; i < 5; i++ {
		w.Clock.Advance(5 * time.Minute)
		w.Engine.Touch(vb.ID)
		tick()
		if !live(b.Token) {
			t.Fatalf("ended early at %d", i)
		}
	}
	w.Clock.Advance(5 * time.Minute) // 30m since login
	w.Engine.Touch(vb.ID)
	tick()
	if live(b.Token) {
		t.Error("the lifetime did not end an active session")
	}
	var idle, life bool
	for _, e := range w.Audit() {
		if e.Event == "session.end" && e.Via == "web" {
			idle = idle || e.Detail == "idle for the user's inactivity-timeout"
			life = life || e.Detail == "session-lifetime reached"
		}
	}
	if !idle || !life {
		t.Errorf("audited ends: idle %v lifetime %v", idle, life)
	}
}

// A-4316: the core's idle warning comes as the web UI's does: a minute before a limit of two minutes or more, half
// way through a shorter one, never with less than 20 s left. On a fake clock, with a user of a one-minute limit and
// one of the default ten: no warning just before its time (the control) and one just after, each user's own; and
// after a request, the one-minute user is not warned again at once.
func TestWebIdleWarningComesInTime(t *testing.T) {
	w := newWebBox(t)
	c := w.Candidate(w.root)
	w.Add(w.root, c, system.UserPath, testbox.F{"name": "dave", "group": "full", "password": w.pw, "allowed-address": []any{"2001:db8::/32", "192.0.2.0/24"}, "inactivity-timeout": "1m"})
	w.MustApply(w.root, c)
	sub, stop := w.Engine.Subscribe()
	defer stop()
	warned := func() map[string]bool {
		out := map[string]bool{}
		for {
			select {
			case ev := <-sub.C:
				if ev.Kind == "session.idle-warning" {
					for _, u := range []string{"alice", "dave"} {
						if strings.Contains(ev.Detail, "user="+u+" ") {
							out[u] = true
						}
					}
				}
			default:
				return out
			}
		}
	}
	tick := func(d time.Duration) map[string]bool {
		w.Clock.Advance(d)
		w.Engine.Tick(t.Context())
		return warned()
	}
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	d, err := w.login("dave", w.pw, "2001:db8::10")
	if err != nil {
		t.Fatal(err)
	}
	warned()
	if got := tick(time.Second); len(got) != 0 {
		t.Fatalf("a warning at once after login: %v", got)
	}
	if got := tick(28 * time.Second); got["dave"] { // 29 s idle of 60: 31 s left
		t.Errorf("dave was warned with 31 s left; his limit is a minute, so half way is 30 s")
	}
	if got := tick(2 * time.Second); !got["dave"] || got["alice"] { // 31 s idle: 29 s left
		t.Errorf("at 31 s idle: warned %v, want dave only", got)
	}
	// A request: the clock starts again, and the next warning is half way again, not at once.
	v, _ := w.Engine.WebSessionByToken(d.Token)
	w.Engine.Touch(v.ID)
	if got := tick(time.Second); got["dave"] {
		t.Errorf("dave was warned again at once after a request")
	}
	if got := tick(8*time.Minute + 27*time.Second); got["alice"] { // alice 8m59s idle: 61 s left (the control)
		t.Errorf("alice was warned with 61 s of her ten minutes left")
	}
	if got := tick(2 * time.Second); !got["alice"] { // 9m01s idle: 59 s left
		t.Errorf("alice was not warned with under a minute of her ten left: %v", got)
	}
}

// At most two password checks run at once box-wide: with both in use a third waits and then gets
// "busy", and with a place free it goes straight in.
func TestWebPasswordChecksAreBounded(t *testing.T) {
	w := newWebBox(t)
	old := commit.WebCheckWait
	commit.WebCheckWait = 50 * time.Millisecond
	defer func() { commit.WebCheckWait = old }()
	release := commit.HoldWebChecks(w.Engine, commit.WebChecks)
	_, err := w.login("alice", w.pw, "192.0.2.10")
	if !errors.Is(err, commit.ErrWebBusy) {
		t.Errorf("both places held: %v", err)
	}
	release()
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Errorf("places free: %v", err)
	}
	// One place held: a login still goes in.
	release = commit.HoldWebChecks(w.Engine, commit.WebChecks-1)
	defer release()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
			t.Errorf("one place free: %v", err)
		}
	}()
	wg.Wait()
}

// The lockout is shared with SSH (A-1560): failures from a source lock it out, the right password
// is then refused from that source and, for IPv6, from the rest of its /64, while another source and
// another /64 log in.
func TestWebLoginLockout(t *testing.T) {
	w := newWebBox(t)
	for i := 0; i < 5; i++ {
		w.login("alice", "wrong", "2001:db8:1::5")
	}
	if _, err := w.login("alice", w.pw, "2001:db8:1::5"); err == nil {
		t.Error("the right password worked from a locked-out source")
	}
	if _, err := w.login("alice", w.pw, "2001:db8:1::99"); err == nil {
		t.Error("another address in the locked /64 got in")
	}
	if _, err := w.login("alice", w.pw, "2001:db8:2::5"); err != nil {
		t.Errorf("another /64: %v", err)
	}
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Errorf("an IPv4 source: %v", err)
	}
}

// noCertRef is a service object whose certificate setting is a plain name, so a test box needs no
// certificate objects (and the zones, ACME accounts and the rest they point at).
func noCertRef(o schema.Object) *schema.Object {
	o.Fields = append([]schema.Field(nil), o.Fields...)
	for i := range o.Fields {
		if o.Fields[i].Name == "certificate" {
			o.Fields[i].Type = schema.String(64)
			o.Fields[i].Default = "management"
		}
	}
	return &o
}
