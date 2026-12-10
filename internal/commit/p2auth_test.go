package commit_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A session's declared source is a client's word, and "ha-replica" is the replicator's marker
// that skips the escalation rule and four more checks. Deny: a restricted user whose session declares it
// is still refused a group with a permission they lack, and the session does not carry the marker.
// Control: the same user is allowed a group with rights they hold.
func TestDeclaredReplicaSourceIsRefused(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "admins", "path-rules": strs("/system/user:read,write", "/test/link:read,write"),
		"permissions": strs("commit", "user-admin")})
	aid := addUser(t, b, root, "ann", "admins", "", "192.0.2.0/24")
	ann := b.Engine.ActorFor("ann", uidOf(t, b, aid))
	s, err := b.Engine.NewSessionWith(ann, commit.SessionOptions{Via: "cli", Source: "ha-replica", Declared: true})
	if err != nil {
		t.Fatal(err)
	}
	info, _ := b.Engine.SessionInfo(s.ID)
	if info.Source == "ha-replica" {
		t.Errorf("the session carries the replicator's marker")
	}
	ann.Session, ann.Source = s.ID, info.Source // as the API fills an actor from its session
	try := func(f F) string {
		c := b.Candidate(ann)
		defer b.Engine.Discard(ann, c)
		if _, _, err := b.Engine.Add(ann, c, system.GroupPath, f, commit.Placement{}); err != nil {
			return problemCode(err)
		}
		for _, p := range b.Commit(ann, c).Problems {
			if p.Severity == schema.SevError {
				return p.Code
			}
		}
		return ""
	}
	if code := try(F{"name": "g1", "path-rules": strs("/test/link:read"), "permissions": strs("shell")}); code != "E-GROUP-5" {
		t.Errorf("a group with shell, from a session that declared ha-replica: %q, want E-GROUP-5", code)
	}
	if code := try(F{"name": "peers", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit")}); code != "" {
		t.Errorf("control: a group with rights the actor holds: %q", code)
	}
}

func newAPIBox(t *testing.T) *tokenBox {
	t.Helper()
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService)}}, func(o *commit.Options) { o.ZoneIndex = fakeZones })
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test:read,write", "/system/user/api-token:read,write"), "permissions": strs("commit"),
		"login-channels": strs("ssh", "api", "web")})
	uid := addUser(t, b, root, "olga", "ops", "", "192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32")
	return &tokenBox{Box: b, root: root, uid: uid}
}

// The API service's allowed-from holds a token as the web service's holds a login. Deny: a token
// whose own allowed-from is wide is refused from outside the service's, over IPv4 and IPv6. Control: the
// same token from inside it works.
func TestAPIServiceAllowedFromHoldsTokens(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("mon", F{"allowed-from": strs("192.0.2.0/24", "2001:db8::/32")})
	x.mustWork(tok, "192.0.2.200")
	x.mustWork(tok, "2001:db8:2::1")
	c := x.Candidate(x.root)
	if !x.Set(x.root, c, system.APIServicePath, schema.SingletonID, F{"allowed-from": strs("192.0.2.0/28", "2001:db8:1::/48"), "force": true}) {
		t.Fatal("set api allowed-from")
	}
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-WEB-2", "W-WEB-3"} })
	x.mustWork(tok, "192.0.2.5")
	x.mustWork(tok, "2001:db8:1::9")
	x.mustRefuse(tok, "192.0.2.200", "source outside the API service's allowed-from")
	x.mustRefuse(tok, "2001:db8:2::1", "source outside the API service's allowed-from")
}

// A login name that is no user's name is recorded as a marker, not as sent, and kept in the
// lockout state under one key for the source. Control: a real user's wrong password is still counted
// and locks the source out, and the user's right password from another source works.
func TestLongLoginNameIsBounded(t *testing.T) {
	w := newWebBox(t)
	long := strings.Repeat("x", 7000)
	for _, src := range []string{"192.0.2.10", "2001:db8:1::5"} {
		if _, err := w.login(long, "whatever", src); err == nil {
			t.Fatal("a 7,000-byte name logged in")
		}
	}
	for _, e := range w.Audit() {
		if len(e.User) > 64 || len(e.Detail) > 512 || len(e.Source) > 64 {
			t.Errorf("an audit entry holds client text of unbounded size: user %d, detail %d, source %d", len(e.User), len(e.Detail), len(e.Source))
		}
	}
	st, err := os.ReadFile(filepath.Join(w.Dir, "login", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(st) > 1024 {
		t.Errorf("state.json is %d bytes after two refused names", len(st))
	}
	// Many different names from one source are one key.
	for i := 0; i < 20; i++ {
		w.login(fmt.Sprintf("name%d", i), "x", "192.0.2.99")
	}
	st, _ = os.ReadFile(filepath.Join(w.Dir, "login", "state.json"))
	if n := strings.Count(string(st), "192.0.2.99"); n > 3 {
		t.Errorf("20 unknown names from one source left %d keys", n)
	}
	// Control: a real user's wrong password counts toward a lockout.
	for i := 0; i < 6; i++ {
		w.login("alice", "wrong-password-"+fmt.Sprint(i), "192.0.2.20")
	}
	if _, err := w.login("alice", w.pw, "192.0.2.20"); err == nil {
		t.Error("control: alice's wrong passwords were not counted: the right one logged in from the locked source")
	}
	if _, err := w.login("alice", w.pw, "192.0.2.21"); err != nil {
		t.Errorf("control: alice from another source: %v", err)
	}
}

func tokenRefusedEntries(x *tokenBox) int {
	n := 0
	for _, e := range x.Audit() {
		if e.Event == "token.refused" {
			n++
		}
	}
	return n
}

// The refused-token audit entry is limited to one a minute for each source, an IPv6
// source counted by its /64. Deny: 40 addresses in one /64 write one entry. Control: another /64, and an
// IPv4 address, each get their own.
func TestTokenAuditLimitIsPerPrefix(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("mon", nil)
	bad := wrongOf(tok)
	for i := 1; i <= 40; i++ {
		x.try(bad, fmt.Sprintf("2001:db8:5::%x", i))
	}
	if n := tokenRefusedEntries(x); n != 1 {
		t.Fatalf("40 addresses in one /64 wrote %d audit entries, want 1", n)
	}
	x.try(bad, "2001:db8:6::1")
	x.try(bad, "192.0.2.77")
	x.try(bad, "192.0.2.78")
	if n := tokenRefusedEntries(x); n != 4 {
		t.Errorf("control: another /64 and two IPv4 addresses made %d entries in all, want 4", n)
	}
}

// The ledger forgets what has expired, and a guessed token id keeps nothing.
func TestTokenLedgerIsPruned(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("mon", nil)
	bad := wrongOf(tok)
	for i := 0; i < 600; i++ {
		x.try(bad, fmt.Sprintf("198.51.%d.%d", i/250, i%250+1))
	}
	_, _, _, use := commit.TokenLedgerSizes(x.Engine)
	if use > 1 {
		t.Errorf("a wrong secret for one token left %d use entries", use)
	}
	// A well-formed token with an id no row has: the id is a real one with its last character changed.
	tid, secret, _ := system.ParseToken(tok)
	last := byte('A')
	if tid[15] == 'A' {
		last = 'B'
	}
	if _, why := x.try("fwt_"+tid[:15]+string(last)+"_"+secret, "192.0.2.50"); why != "unknown token" {
		t.Fatalf("the guessed id was refused for %q, want an unknown token", why)
	}
	if _, _, _, use2 := commit.TokenLedgerSizes(x.Engine); use2 != use {
		t.Errorf("a token id that does not exist added a use entry: %d, was %d", use2, use)
	}
	x.Clock.Advance(3 * time.Hour)
	x.try(bad, "192.0.2.51")
	f, l, a, _ := commit.TokenLedgerSizes(x.Engine)
	if f > 10 || l > 10 || a > 700 {
		t.Errorf("after the windows passed: %d failures, %d locks, %d audit marks", f, l, a)
	}
}

// A web session does not outlive the reason it was valid. Deny, each ends the session: the
// password changed by someone else, the group losing the web channel, the user deleted and made again
// under the same name. Controls: the session that changes its own password stays, and a commit that
// changes none of these leaves the session.
func TestWebSessionEndsWhenItsFootingGoes(t *testing.T) {
	alive := func(w *webBox, tok string) bool { _, ok := w.Engine.WebSessionByToken(tok); return ok }
	// A group with the web channel and a user in it, for the cases that change them.
	setup := func(t *testing.T) (*webBox, string) {
		w := newWebBox(t)
		gid := addGroup(t, w.Box, F{"name": "webops", "path-rules": strs("/test:read,write"), "permissions": strs("commit"), "login-channels": strs("web", "ssh")})
		addUser(t, w.Box, w.root, "carol", "webops", w.pw, "192.0.2.0/24")
		return w, gid
	}
	t.Run("password", func(t *testing.T) {
		w, _ := setup(t)
		a, err := w.login("alice", w.pw, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := w.login("alice", w.pw, "192.0.2.11")
		other, err := w.login("carol", w.pw, "192.0.2.12")
		if err != nil {
			t.Fatal(err)
		}
		// An unrelated commit: nothing ends.
		w.setWeb(system.WebServicePath, F{"max-sessions": 30})
		if !alive(w, a.Token) || !alive(w, b.Token) || !alive(w, other.Token) {
			t.Fatal("control: a commit that touches no user ended a session")
		}
		sess, _ := w.Engine.WebSessionByToken(a.Token)
		actor := w.Engine.ActorForSession("alice")
		actor.Via, actor.Session = "web", sess.ID
		if _, err := w.Engine.RunAction(bg, actor, system.UserPath, "alice", "set-password", map[string]any{"password": newPassword(t), "current-password": w.pw}); err != nil {
			t.Fatalf("set-password: %v", err)
		}
		if !alive(w, a.Token) {
			t.Error("the session that changed the password was ended")
		}
		if alive(w, b.Token) {
			t.Error("alice's other web session survived her password change")
		}
		if !alive(w, other.Token) {
			t.Error("another user's session was ended by alice's password change")
		}
	})
	t.Run("channel", func(t *testing.T) {
		w, gid := setup(t)
		a, err := w.login("carol", w.pw, "192.0.2.13")
		if err != nil {
			t.Fatal(err)
		}
		keep, _ := w.login("alice", w.pw, "2001:db8:1::6")
		c := w.Candidate(w.root)
		w.Set(w.root, c, system.GroupPath, gid, F{"login-channels": strs("ssh")})
		w.MustApply(w.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-GROUP-2"} })
		if alive(w, a.Token) {
			t.Error("the session survived its group losing the web channel")
		}
		if !alive(w, keep.Token) {
			t.Error("control: a user whose group kept the channel lost the session")
		}
	})
	t.Run("recreated", func(t *testing.T) {
		w, _ := setup(t)
		a, err := w.login("carol", w.pw, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		c := w.Candidate(w.root)
		if _, err := w.Engine.Remove(w.root, c, system.UserPath, "carol"); err != nil {
			t.Fatal(err)
		}
		w.MustApply(w.root, c)
		addUser(t, w.Box, w.root, "carol", "webops", w.pw, "192.0.2.0/24")
		if alive(w, a.Token) {
			t.Error("the session followed the name to a new user row")
		}
	})
}

// A token whose allowed-from names a zone works from that zone's link-local address, and only
// there. Controls: another zone and no zone are refused.
func TestZonedTokenSource(t *testing.T) {
	x := newAPIBox(t)
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.UserPath, "olga", F{"allowed-address": strs("192.0.2.0/24", "fe80::/10")})
	x.MustApply(x.root, c)
	tok, _ := x.token("ll", F{"allowed-from": strs("fe80::/64%lan0")})
	x.mustWork(tok, "fe80::5%lan0")
	x.mustRefuse(tok, "fe80::5%lan1", "source outside allowed-from")
	x.mustRefuse(tok, "fe80::5", "source outside allowed-from")
}
