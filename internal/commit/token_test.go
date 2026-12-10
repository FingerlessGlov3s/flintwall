package commit_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// tokenBox has a group ops (read and write under /test, the api channel), a user olga in it who may log
// in from the documentation ranges, and helpers to make tokens.
type tokenBox struct {
	*testbox.Box
	root commit.Actor
	uid  string
}

// fakeZones is the test box's interfaces: lan0 and eth0 are index 2, wan0 and eth1 index 3 (A-5650).
func fakeZones(z string) (int, bool) {
	switch z {
	case "lan0", "eth0", "2":
		return 2, true
	case "wan0", "eth1", "3":
		return 3, true
	}
	return 0, false
}

func newTokenBox(t *testing.T) *tokenBox {
	b := testbox.New(t, func(o *commit.Options) { o.ZoneIndex = fakeZones })
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test:read,write", "/system/user/api-token:read,write"), "permissions": strs("commit"),
		"login-channels": strs("ssh", "api")})
	uid := addUser(t, b, root, "olga", "ops", "", "192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32", "fe80::/10")
	return &tokenBox{Box: b, root: root, uid: uid}
}

// token adds a token as root and returns the token string and its row id.
func (x *tokenBox) token(name string, over F) (string, string) {
	x.T.Helper()
	f := F{"name": name, "user": "olga", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}
	for k, v := range over {
		f[k] = v
	}
	c := x.Candidate(x.root)
	id, info, err := x.Engine.Add(x.root, c, system.TokenPath, f, commit.Placement{})
	if err != nil {
		x.T.Fatalf("add token: %v", err)
	}
	if len(info.Revealed) != 1 {
		x.T.Fatalf("revealed %+v", info.Revealed)
	}
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	return info.Revealed[0].Value, id
}

func (x *tokenBox) try(token, source string) (commit.Actor, string) {
	a, err := x.Engine.TokenActor(token, source, "")
	if err != nil {
		var tr *commit.TokenRefusal
		if errors.As(err, &tr) {
			return commit.Actor{}, tr.Reason
		}
		x.T.Fatalf("not a refusal: %v", err)
	}
	return a, ""
}

func (x *tokenBox) mustWork(token, source string) commit.Actor {
	x.T.Helper()
	a, why := x.try(token, source)
	if why != "" {
		x.T.Fatalf("%s: refused: %s", source, why)
	}
	return a
}

func (x *tokenBox) mustRefuse(token, source, reason string) {
	x.T.Helper()
	x.mustRefuseKeep(token, source, reason)
	// Past the lockout window, so a run of refusals from one source in a test isn't a lockout.
	x.Clock.Advance(20 * time.Minute)
}

// mustRefuseKeep is mustRefuse without moving the clock, for the lockout test.
func (x *tokenBox) mustRefuseKeep(token, source, reason string) {
	x.T.Helper()
	if _, why := x.try(token, source); why != reason {
		x.T.Errorf("%s: refused for %q, want %q", source, why, reason)
	}
}

func wrongOf(token string) string {
	b := []byte(token)
	if b[len(b)-1] == 'A' {
		b[len(b)-1] = 'B'
	} else {
		b[len(b)-1] = 'A'
	}
	return string(b)
}

// The token is shown once, in the shape fwt_<id>_<secret>, stored only as a hash, and found nowhere
// else: not on disk, in the audit log, a read of the row or its status. Control: the token works.
func TestTokenIsShownOnceAndStoredHashed(t *testing.T) {
	x := newTokenBox(t)
	tok, id := x.token("mon", nil)
	tid, secret, ok := system.ParseToken(tok)
	if !ok || len(tid) != 16 || len(secret) != 43 {
		t.Fatalf("token %q has the wrong shape", tok)
	}
	x.mustWork(tok, "192.0.2.10")
	ref := rowSecretRef(t, x.Box, system.TokenPath, id, "secret")
	stored, err := x.Engine.Secrets().Get(ref)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(secret))
	if string(stored) != hex.EncodeToString(sum[:]) {
		t.Errorf("the store holds %q, want the SHA-256 of the secret", stored)
	}
	if hits := filesHolding(x.Dir, secret); len(hits) != 0 {
		t.Errorf("the secret is on disk: %v", hits)
	}
	for _, e := range x.Audit() {
		if strings.Contains(e.New+e.Old+e.Detail+e.Path+e.Field, secret) {
			t.Errorf("an audit entry holds the secret: %+v", e)
		}
	}
	text, _ := x.Engine.ExportTextWith(x.root, commit.TextExportOptions{ShowSecrets: true})
	if strings.Contains(text, secret) {
		t.Error("an export with show-secrets holds the secret: only its hash is kept")
	}
	st, err := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "mon")
	if err != nil {
		t.Fatal(err)
	}
	if st["id"] != "fwt_"+tid || st["state"] != "active" || st["token"] != true {
		t.Errorf("status %v", st)
	}
	for _, v := range st {
		if s, ok := v.(string); ok && strings.Contains(s, secret) {
			t.Errorf("status holds the secret: %v", st)
		}
	}
	_, cfg := x.Engine.Running()
	row, _ := cfg.Row(system.TokenPath, id)
	if info := x.Engine.SecretInfo(system.Token.Field("secret"), row.Get("secret")); info.Ref == "" || !info.IsSet {
		t.Errorf("a read of the secret field: %+v", info)
	}
	// An id or a creation time can't be given.
	c := x.Candidate(x.root)
	if _, _, err := x.Engine.Add(x.root, c, system.TokenPath, F{"name": "x", "user": "olga", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24"), "token-id": "AAAAAAAAAAAAAAAA"}, commit.Placement{}); err == nil {
		t.Error("a token id was taken from the client")
	}
}

// Every refusal has its reason, and each has the control that the same token works from inside. The
// sources are IPv4, IPv6, IPv4-mapped, and a link-local one with and without its zone.
func TestTokenRefusalsEachHaveTheirReason(t *testing.T) {
	x := newTokenBox(t)
	tok, _ := x.token("mon", nil)
	// Inside: IPv4, IPv6, IPv4-mapped.
	for _, src := range []string{"192.0.2.10", "2001:db8::10", "::ffff:192.0.2.10", "2001:db8:ffff::1"} {
		x.mustWork(tok, src)
	}
	// Outside, for each family.
	for _, src := range []string{"198.51.100.10", "2001:db9::1", "::ffff:198.51.100.10", "2001:4860::1"} {
		x.mustRefuse(tok, src, "source outside allowed-from")
	}
	x.mustWork(tok, "192.0.2.10")
	x.mustRefuse(wrongOf(tok), "192.0.2.10", "wrong secret")
	x.mustRefuse("fwt_AAAAAAAAAAAAAAAA_"+strings.Repeat("A", 43), "192.0.2.10", "unknown token")
	x.mustRefuse("nonsense", "192.0.2.10", "not a token")
	x.mustWork(tok, "192.0.2.10")

	// Link-local needs its zone, on both sides.
	ll, _ := x.token("ll", F{"allowed-from": strs("fe80::/64%lan0")})
	x.mustWork(ll, "fe80::1%lan0")
	x.mustRefuse(ll, "fe80::1%wan0", "source outside allowed-from")
	x.mustRefuse(ll, "fe80::1", "source outside allowed-from")

	// Disabled, then enabled (the control).
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.TokenPath, "mon", F{"disabled": true})
	x.MustApply(x.root, c)
	x.mustRefuse(tok, "192.0.2.10", "token disabled")
	c = x.Candidate(x.root)
	x.Set(x.root, c, system.TokenPath, "mon", F{"disabled": false})
	x.MustApply(x.root, c)
	x.mustWork(tok, "192.0.2.10")

	// The user disabled.
	c = x.Candidate(x.root)
	x.Set(x.root, c, system.UserPath, "olga", F{"disabled": true})
	x.MustApply(x.root, c)
	x.mustRefuse(tok, "192.0.2.10", "user disabled")
	c = x.Candidate(x.root)
	x.Set(x.root, c, system.UserPath, "olga", F{"disabled": false})
	x.MustApply(x.root, c)
	x.mustWork(tok, "192.0.2.10")

	// Expired.
	short, _ := x.token("short", F{"expires": "2h"})
	x.mustWork(short, "192.0.2.10")
	x.Clock.Advance(3 * time.Hour)
	x.mustRefuse(short, "192.0.2.10", "token expired")
	x.mustWork(tok, "192.0.2.10")

	// Revoked.
	if _, err := x.Engine.RunAction(context.Background(), x.root, system.TokenPath, "mon", "revoke", nil); err != nil {
		t.Fatal(err)
	}
	x.mustRefuse(tok, "192.0.2.10", "secret revoked")
	x.mustWork(ll, "fe80::1%lan0")
}

// The token's rights are its scope within its group's rules, and its permissions within its group's:
// never more. Controls: a write scope writes, and a permission it holds is held.
func TestTokenRightsAreAnIntersection(t *testing.T) {
	x := newTokenBox(t)
	ro, _ := x.token("ro", nil)
	rw, _ := x.token("rw", F{"scope": strs("/test:read,write"), "permissions": strs("commit")})
	a := x.mustWork(ro, "192.0.2.10")
	if !a.CanRead("/test/link") || a.CanWrite("/test/link") || a.CanRead("/firewall") || a.Can(commit.PermCommit) {
		t.Errorf("a read token: read link %v, write link %v, read firewall %v, commit %v", a.CanRead("/test/link"), a.CanWrite("/test/link"), a.CanRead("/firewall"), a.Can(commit.PermCommit))
	}
	b := x.mustWork(rw, "192.0.2.10")
	if !b.CanWrite("/test/link") || !b.Can(commit.PermCommit) || b.Can(commit.PermShell) || b.CanWrite("/firewall") {
		t.Errorf("a write token: write link %v, commit %v, shell %v, write firewall %v", b.CanWrite("/test/link"), b.Can(commit.PermCommit), b.Can(commit.PermShell), b.CanWrite("/firewall"))
	}
	// A narrower scope than the group: the token writes only there, though its group writes all of /test.
	narrow := x.mustWork(mustTok(x, "narrow", F{"scope": strs("/test/link:read,write")}), "192.0.2.10")
	if !narrow.CanWrite("/test/link") || narrow.CanWrite("/test/tunnel") || !narrow.CanRead("/test/link") || narrow.CanRead("/test/tunnel") {
		t.Errorf("a narrow token: write link %v, write tunnel %v, read tunnel %v", narrow.CanWrite("/test/link"), narrow.CanWrite("/test/tunnel"), narrow.CanRead("/test/tunnel"))
	}
	if b.Token != "olga/rw" || b.Via != "api" || b.Source != "192.0.2.10" {
		t.Errorf("actor %+v", b)
	}
	// The write token makes a change, and the audit entry names the token.
	c, err := x.Engine.NewCandidate(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Engine.Add(b, c.ID, "/test/link", F{"name": "lan7"}, commit.Placement{}); err != nil {
		t.Fatalf("a write token's edit: %v", err)
	}
	rep, err := x.Engine.Commit(context.Background(), commit.Request{Actor: b, Candidate: c.ID, Message: "by token"})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("commit: %v %+v", err, rep)
	}
	named := false
	for _, e := range x.Audit() {
		if e.Event == "commit.applied" && e.Token == "olga/rw" {
			named = true
		}
	}
	if !named {
		t.Error("the audit entry of a token's commit doesn't carry the token's name")
	}
	if _, err := x.Engine.NewCandidate(a); err == nil || !strings.Contains(err.Error(), "write permission") {
		t.Errorf("a read token starting an edit: %v", err)
	}
}

func mustCand(t *testing.T, e *commit.Engine, a commit.Actor) string {
	t.Helper()
	c, err := e.NewCandidate(a)
	if err != nil {
		t.Fatal(err)
	}
	return c.ID
}

// Lockout counts refused uses per source: an IPv4 address alone, an IPv6 /64. A locked source is refused
// even with the right token (it isn't checked). Controls: another address, another /64.
func TestTokenLockoutPerSource(t *testing.T) {
	x := newTokenBox(t)
	tok, _ := x.token("mon", nil)
	for i := 0; i < 5; i++ {
		x.mustRefuseKeep(wrongOf(tok), "2001:db8:1::10", "wrong secret")
	}
	x.mustRefuseKeep(tok, "2001:db8:1::99", "source locked out") // the same /64, the right token
	x.mustWork(tok, "2001:db8:2::10")                            // another /64
	x.mustWork(tok, "192.0.2.10")
	for i := 0; i < 5; i++ {
		x.mustRefuseKeep(wrongOf(tok), "192.0.2.50", "wrong secret")
	}
	x.mustRefuseKeep(tok, "192.0.2.50", "source locked out")
	x.mustWork(tok, "192.0.2.51")                                   // IPv4 is counted by address
	x.mustRefuseKeep(tok, "::ffff:192.0.2.50", "source locked out") // the mapped form is the same source
	// It lifts when the lockout duration has passed.
	x.Clock.Advance(time.Hour)
	x.mustWork(tok, "192.0.2.50")
	// Every guess waited a second; a locked source's refusals did not.
	waits := 0
	for _, d := range x.Pauses.Asked() {
		if d == time.Second {
			waits++
		}
	}
	if waits < 10 {
		t.Errorf("%d one-second waits for 10 wrong guesses", waits)
	}
}

// Rotate and revoke act at once with no commit of the operator's, and a rollback can't bring the old
// secret back. Control: an unrelated rollback leaves a live token working.
func TestTokenRotateAndRevokeSurviveRollback(t *testing.T) {
	x := newTokenBox(t)
	tok, id := x.token("mon", nil)
	other, _ := x.token("other", nil)
	_, cfgBefore := x.Engine.Running()
	revBefore, _ := x.Engine.Running()
	_ = cfgBefore
	out, err := x.Engine.RunAction(context.Background(), x.root, system.TokenPath, "mon", "rotate", nil)
	if err != nil {
		t.Fatal(err)
	}
	newTok, _ := out["token"].(string)
	if _, _, ok := tokParts(newTok); !ok || newTok == tok {
		t.Fatalf("rotate gave %q", newTok)
	}
	x.mustRefuse(tok, "192.0.2.10", "wrong secret") // the row holds the new secret now
	x.mustWork(newTok, "192.0.2.10")
	if oid, _, _ := tokParts(tok); oid == "" {
		t.Fatal("no id")
	} else if nid, _, _ := tokParts(newTok); nid != oid {
		t.Errorf("the id changed on rotate: %s to %s", oid, nid)
	}
	// Roll back to before the rotation: a rollback never changes an existing user's tokens (A-3159), so the
	// token keeps the new secret, and the old secret, which a rollback could only have brought back, stays
	// dead.
	if _, err := x.Engine.Rollback(context.Background(), x.root, revBefore, "undo", nil, false); err != nil {
		t.Fatal(err)
	}
	x.mustRefuse(tok, "192.0.2.10", "wrong secret")
	x.mustWork(newTok, "192.0.2.10")
	st, _ := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, id)
	if st["state"] != "active" {
		t.Errorf("state after a rollback past a rotation: %v", st["state"])
	}
	// The control: another token is untouched by all of it, and rotate again makes the first usable.
	x.mustWork(other, "192.0.2.10")
	out, err = x.Engine.RunAction(context.Background(), x.root, system.TokenPath, "mon", "rotate", nil)
	if err != nil {
		t.Fatal(err)
	}
	x.mustWork(out["token"].(string), "192.0.2.10")

	// Revoke is not undone by a rollback either, and says revoked.
	_, revNow := revisionOf(x)
	if _, err := x.Engine.RunAction(context.Background(), x.root, system.TokenPath, "other", "revoke", nil); err != nil {
		t.Fatal(err)
	}
	x.mustRefuse(other, "192.0.2.10", "secret revoked")
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.TokenPath, "other", F{"comment": "later"})
	x.MustApply(x.root, c)
	if _, err := x.Engine.Rollback(context.Background(), x.root, revNow, "undo", nil, false); err != nil {
		t.Fatal(err)
	}
	x.mustRefuse(other, "192.0.2.10", "secret revoked")
	if st, _ := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "other"); st["state"] != "revoked" {
		t.Errorf("state: %v", st["state"])
	}
	// An unrelated rollback keeps a live token working.
	live := out["token"].(string)
	revLive, _ := revisionOf(x)
	_ = revLive
	c = x.Candidate(x.root)
	x.Add(x.root, c, "/test/link", F{"name": "lan1"})
	x.MustApply(x.root, c)
	if _, err := x.Engine.Rollback(context.Background(), x.root, mustRev(x), "undo", nil, false); err != nil {
		t.Fatal(err)
	}
	x.mustWork(live, "192.0.2.10")
}

func tokParts(tok string) (string, string, bool) {
	id, secret, ok := system.ParseToken(tok)
	return id, secret, ok
}

func revisionOf(x *tokenBox) (int, int) { r, _ := x.Engine.Running(); return r, r }

// mustRev is the revision before the last commit.
func mustRev(x *tokenBox) int { r, _ := x.Engine.Running(); return r - 1 }

// The rules a token row must keep: its user, scope, permissions, sources and channel, each with the
// near-miss that passes.
func TestTokenValidation(t *testing.T) {
	x := newTokenBox(t)
	try := func(over F) (string, []string) {
		f := F{"name": "v", "user": "olga", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")}
		for k, v := range over {
			f[k] = v
		}
		c := x.Candidate(x.root)
		defer x.Engine.Discard(x.root, c)
		if _, _, err := x.Engine.Add(x.root, c, system.TokenPath, f, commit.Placement{}); err != nil {
			return problemCode(err), nil
		}
		rep := x.Commit(x.root, c, func(r *commit.Request) { r.DryRun = true })
		var codes []string
		for _, p := range rep.Problems {
			codes = append(codes, p.Code)
		}
		for _, p := range rep.Problems {
			if p.Severity == "error" {
				return p.Code, codes
			}
		}
		return "", codes
	}
	if code, _ := try(nil); code != "" {
		t.Fatalf("control: %s", code)
	}
	for name, c := range map[string]struct {
		over F
		want string
	}{
		"scope beyond the group":      {F{"scope": strs("/firewall:read")}, "E-TOKEN-2"},
		"a verb the group lacks":      {F{"scope": strs("/test:read,write", "/system/user:write")}, "E-TOKEN-2"},
		"permission beyond the group": {F{"permissions": strs("reboot")}, "E-TOKEN-4"},
		"shell":                       {F{"permissions": strs("shell")}, "E-TOKEN-5"},
		"dns-raw":                     {F{"permissions": strs("dns-raw")}, "E-TOKEN-5"},
		"outside allowed-address":     {F{"allowed-from": strs("203.0.113.0/24")}, "E-TOKEN-3"},
		"a wider prefix":              {F{"allowed-from": strs("192.0.0.0/16")}, "E-TOKEN-3"},
	} {
		if code, _ := try(c.over); code != c.want {
			t.Errorf("%s: %q, want %s", name, code, c.want)
		}
	}
	// Near-misses: the narrowest scope, the permission the group has, a source inside.
	for name, over := range map[string]F{"a narrower scope": {"scope": strs("/test/link:read")}, "a held permission": {"permissions": strs("commit")},
		"a smaller prefix": {"allowed-from": strs("192.0.2.128/25")}, "an IPv6 source": {"allowed-from": strs("2001:db8:5::/48")}} {
		if code, _ := try(over); code != "" {
			t.Errorf("near-miss %s: %s", name, code)
		}
	}
	// The user's group has no api channel.
	rid := addUser(t, x.Box, x.root, "rex", "ops", "", "192.0.2.0/24")
	_ = rid
	addGroup(t, x.Box, F{"name": "noapi", "path-rules": strs("/test:read"), "login-channels": strs("ssh")})
	addUser(t, x.Box, x.root, "nia", "noapi", "", "192.0.2.0/24")
	if code, _ := try(F{"user": "nia"}); code != "E-TOKEN-6" {
		t.Errorf("a group without the api channel: %s", code)
	}
	if code, _ := try(F{"user": "rex"}); code != "" {
		t.Errorf("control: a user whose group has api: %s", code)
	}
	// Warnings.
	if _, codes := try(F{"expires": "unlimited"}); !contains(codes, "W-TOKEN-1") {
		t.Errorf("unlimited: %v", codes)
	}
	if _, codes := try(nil); contains(codes, "W-TOKEN-1") {
		t.Errorf("W-TOKEN-1 raised for an expiring token")
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Expires is kept as a date counted from creation: editing another field later doesn't move it.
func TestTokenExpiryIsKeptAsADate(t *testing.T) {
	x := newTokenBox(t)
	_, id := x.token("mon", F{"expires": "30d"})
	exp := rowSecretRef(t, x.Box, system.TokenPath, id, "expires")
	want := x.Clock.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if exp != want {
		t.Fatalf("expires %q, want %q", exp, want)
	}
	x.Clock.Advance(48 * time.Hour)
	c := x.Candidate(x.root)
	x.Set(x.root, c, system.TokenPath, "mon", F{"comment": "edited"})
	x.MustApply(x.root, c)
	if got := rowSecretRef(t, x.Box, system.TokenPath, id, "expires"); got != want {
		t.Errorf("an edit of the comment moved the expiry: %q", got)
	}
	// And the default is 90 days.
	_, id2 := x.token("dflt", nil)
	if got := rowSecretRef(t, x.Box, system.TokenPath, id2, "expires"); got != x.Clock.Now().Add(90*24*time.Hour).UTC().Format(time.RFC3339) {
		t.Errorf("default expiry %q", got)
	}
}

// Self-service (A-1542): a user without user-admin makes tokens for their own account, not another's.
// Controls: user-admin does either.
func TestTokenSelfService(t *testing.T) {
	x := newTokenBox(t)
	addUser(t, x.Box, x.root, "pat", "ops", "", "192.0.2.0/24")
	olga := x.Engine.ActorFor("olga", uidOf(t, x.Box, "olga"))
	olga.Session = x.Session("olga").Session
	fields := func(user string) F {
		return F{"name": "mine" + user, "user": user, "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")}
	}
	c := mustCand(t, x.Engine, olga)
	if _, info, err := x.Engine.Add(olga, c, system.TokenPath, fields("olga"), commit.Placement{}); err != nil || len(info.Revealed) != 1 {
		t.Fatalf("own token: %v %+v", err, info.Revealed)
	}
	rep, err := x.Engine.Commit(context.Background(), commit.Request{Actor: olga, Candidate: c, Message: "mine"})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("commit: %v %+v", err, rep)
	}
	c = mustCand(t, x.Engine, olga)
	if _, _, err := x.Engine.Add(olga, c, system.TokenPath, fields("pat"), commit.Placement{}); problemCode(err) != "E-PERM" {
		t.Errorf("another user's token: %v", err)
	}
	if _, err := x.Engine.RunAction(context.Background(), olga, system.TokenPath, "minepat", "revoke", nil); err == nil {
		t.Error("revoking a token that isn't there succeeded")
	}
	if _, err := x.Engine.RunAction(context.Background(), olga, system.TokenPath, "mineolga", "rotate", nil); err != nil {
		t.Errorf("rotating your own: %v", err)
	}
	// Control: root makes pat's, and olga can't rotate it.
	x.token("patstoken", F{"user": "pat", "allowed-from": strs("192.0.2.0/24")})
	if _, err := x.Engine.RunAction(context.Background(), olga, system.TokenPath, "patstoken", "rotate", nil); err == nil {
		t.Error("olga rotated pat's token")
	}
}

// A refused use is audited, at most once a minute for each source, with the reason and never the
// token; use is recorded outside the config (no commit).
func TestTokenRefusalsAreAuditedAndUseIsRecorded(t *testing.T) {
	x := newTokenBox(t)
	tok, _ := x.token("mon", nil)
	revBefore, _ := x.Engine.Running()
	x.mustWork(tok, "192.0.2.10")
	st, _ := x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "mon")
	if st["last-used"] == "" || st["last-used-from"] != "192.0.2.10" {
		t.Errorf("use not recorded: %v", st)
	}
	if rev, _ := x.Engine.Running(); rev != revBefore {
		t.Error("a use made a commit")
	}
	for i := 0; i < 3; i++ {
		x.mustRefuseKeep(wrongOf(tok), "192.0.2.77", "wrong secret")
	}
	count := func() int {
		n := 0
		for _, e := range x.Audit() {
			if e.Event == "token.refused" && e.Source == "192.0.2.77" {
				n++
				if strings.Contains(e.Detail, wrongOf(tok)) || strings.Contains(e.Detail, tok) {
					t.Errorf("the entry holds the token: %+v", e)
				}
				if !strings.Contains(e.Detail, "wrong secret") {
					t.Errorf("no reason: %+v", e)
				}
			}
		}
		return n
	}
	if n := count(); n != 1 {
		t.Errorf("%d entries for three refusals in a minute, want 1", n)
	}
	x.Clock.Advance(2 * time.Minute)
	x.mustRefuseKeep(wrongOf(tok), "192.0.2.77", "wrong secret")
	if n := count(); n != 2 {
		t.Errorf("%d entries after a minute, want 2", n)
	}
	st, _ = x.Engine.RowStatus(context.Background(), x.root, system.TokenPath, "mon")
	if st["refused-uses"] != 4 || st["last-refused-from"] != "192.0.2.77" {
		t.Errorf("refused uses: %v", st)
	}
}

// Tokens near their end raise an alarm, and one past it another; both clear when the token goes.
func TestTokenExpiryAlarms(t *testing.T) {
	x := newTokenBox(t)
	x.token("soon", F{"expires": "10d"})
	x.token("later", F{"expires": "60d"})
	if _, ok := engineAlarm(x.Engine, "token-expiring:olga/soon"); !ok {
		t.Fatalf("no expiring alarm: %+v", x.Engine.Alarms())
	}
	if _, ok := engineAlarm(x.Engine, "token-expiring:olga/later"); ok {
		t.Error("control: an alarm for a token with 60 days left")
	}
	x.Clock.Advance(11 * 24 * time.Hour)
	if err := x.Engine.Housekeep(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, ok := engineAlarm(x.Engine, "token-expired:olga/soon"); !ok {
		t.Errorf("no expired alarm: %+v", x.Engine.Alarms())
	}
	if _, ok := engineAlarm(x.Engine, "token-expiring:olga/soon"); ok {
		t.Error("the expiring alarm stands after it expired")
	}
	c := x.Candidate(x.root)
	if _, err := x.Engine.Remove(x.root, c, system.TokenPath, "soon"); err != nil {
		t.Fatal(err)
	}
	x.MustApply(x.root, c)
	if _, ok := engineAlarm(x.Engine, "token-expired:olga/soon"); ok {
		t.Error("the alarm stands after the token is removed")
	}
}

func mustTok(x *tokenBox, name string, over F) string { tok, _ := x.token(name, over); return tok }

// clear-lockouts lifts the source lockouts of the token path too, not only the users': the refused
// source is refused before (even with the right token) and served after, and it says how many sources it
// cleared. IPv4, IPv6 and a link-local source with and without its zone. Controls: an unlocked source is
// served throughout, and an unrelated source stays unlocked.
func TestClearLockoutsLiftsTokenSources(t *testing.T) {
	x := newTokenBox(t)
	tok, _ := x.token("mon", F{"allowed-from": strs("192.0.2.0/24", "2001:db8::/32", "fe80::/10%eth0")})
	srcs := []string{"192.0.2.50", "2001:db8:1::10", "fe80::10%eth0", "fe80:0:0:1::20%2"}
	const bare = "fe80:0:0:2::30" // a link-local source with no zone: never served, but locked out like the rest
	for i := 0; i < 5; i++ {
		x.mustRefuseKeep(wrongOf(tok), bare, "wrong secret")
	}
	x.mustRefuseKeep(tok, bare, "source locked out")
	for _, s := range srcs {
		for i := 0; i < 5; i++ {
			x.mustRefuseKeep(wrongOf(tok), s, "wrong secret")
		}
		x.mustRefuseKeep(tok, s, "source locked out")
	}
	x.mustWork(tok, "192.0.2.51") // control: a source that was never locked
	out, err := x.Engine.RunAction(context.Background(), x.root, system.UserSettingsPath, "", "clear-lockouts", nil)
	if err != nil {
		t.Fatalf("clear-lockouts: %v", err)
	}
	if out["cleared-token-sources"] != 5 {
		t.Errorf("cleared token sources: %v, want 5 (%v)", out["cleared-token-sources"], out)
	}
	x.mustRefuseKeep(tok, bare, "source outside allowed-from") // no longer locked out: the refusal is the real reason
	for _, s := range srcs {
		x.mustWork(tok, s)
	}
	x.mustWork(tok, "192.0.2.51")
}
