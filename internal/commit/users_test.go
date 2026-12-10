package commit_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func newPassword(t *testing.T) string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Pw-" + hex.EncodeToString(b)
}

// knownPasswords is the password each test user was made with, by box and name, so a test can give the
// current password the actions on a user's own row ask for (A-2260).
var knownPasswords sync.Map

func passwordOf(b *testbox.Box, user string) string {
	v, _ := knownPasswords.Load(b.Dir + "/" + user)
	s, _ := v.(string)
	return s
}

func addUser(t *testing.T, b *testbox.Box, a commit.Actor, name, group, pw string, allowed ...string) string {
	t.Helper()
	knownPasswords.Store(b.Dir+"/"+name, pw)
	c := b.Candidate(a)
	f := F{"name": name, "group": group, "allowed-address": toAny(allowed)}
	if pw != "" {
		f["password"] = pw
	}
	id := b.Add(a, c, system.UserPath, f)
	b.MustApply(a, c)
	return id
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func problemCode(err error) string {
	var ce *commit.Error
	if errors.As(err, &ce) && len(ce.Problems) > 0 {
		return ce.Problems[0].Code
	}
	return ""
}

// The password is stored as an argon2id hash, the login cache gets it, and the policy is
// enforced when it's set.
func TestPasswordIsHashedAndReachesTheCache(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	pw := newPassword(t)
	id := addUser(t, b, root, "alice", "full", pw, "192.0.2.0/24", "2001:db8::/32")

	_, cfg := b.Engine.Running()
	row, _ := cfg.Row(system.UserPath, id)
	ref := row.Get("password").Str()
	if !strings.HasPrefix(ref, "secret:") {
		t.Fatalf("config holds %q, not a reference", ref)
	}
	stored, err := b.Engine.Secrets().Get(ref)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), pw) || !strings.HasPrefix(string(stored), "$argon2id$") {
		t.Fatalf("the secret store holds %q, not an argon2id hash", stored)
	}

	// The same password again is no change; a new one is.
	c := b.Candidate(root)
	if b.Set(root, c, system.UserPath, "alice", F{"password": pw}) {
		t.Error("the same password again was staged as a change")
	}
	if !b.Set(root, c, system.UserPath, "alice", F{"password": newPassword(t)}) {
		t.Error("a new password wasn't staged")
	}
	b.Engine.Discard(root, c)

	// The policy: too short, and containing the name, are refused, a good one is the control.
	c = b.Candidate(root)
	for name, bad := range map[string]string{"short": "Ab1-short", "the user's name": "xx-Alice-" + newPassword(t)} {
		if _, _, err := b.Engine.Set(root, c, system.UserPath, "alice", F{"password": bad}, false); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("%s: the refusal quotes the password", name)
		}
	}

	// The login cache, read from disk as the helper would, checks it.
	cache, err := login.Open(filepath.Join(b.Dir, "login"), true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := cache.CheckPassword(login.Request{User: "alice", Password: []byte(pw), Source: "192.0.2.7", Channel: "ssh", Now: now}); err != nil {
		t.Errorf("the right password from the cache: %v", err)
	}
	if err := cache.CheckPassword(login.Request{User: "alice", Password: []byte(pw + "x"), Source: "192.0.2.7", Channel: "ssh", Now: now}); err == nil {
		t.Error("a wrong password was accepted")
	}
	if err := cache.CheckPassword(login.Request{User: "alice", Password: []byte(pw), Source: "::ffff:192.0.2.8", Channel: "ssh", Now: now}); err != nil {
		t.Errorf("an IPv4-mapped source: %v", err)
	}
	if err := cache.CheckPassword(login.Request{User: "alice", Password: []byte(pw), Source: "2001:db8::9", Channel: "ssh", Now: now}); err != nil {
		t.Errorf("IPv6: %v", err)
	}
	if err := cache.CheckPassword(login.Request{User: "alice", Password: []byte(pw), Source: "198.51.100.1", Channel: "ssh", Now: now}); err == nil {
		t.Error("a source outside allowed-address was accepted")
	}
	u, _ := cache.User("alice")
	if u.UID < 2000 || !u.Shell || u.Group != "full" {
		t.Errorf("cache entry: %+v", u)
	}

	// T-LOGIN-2: a commit that changes no user leaves the cache alone, and one that does
	// rewrites it.
	info1, _ := os.Stat(filepath.Join(b.Dir, "login", login.UsersFile))
	b.Base(root)
	info2, _ := os.Stat(filepath.Join(b.Dir, "login", login.UsersFile))
	if !info1.ModTime().Equal(info2.ModTime()) {
		t.Error("an unrelated commit rewrote the login cache")
	}
	addUser(t, b, root, "bob", "read", "", "198.51.100.0/24")
	cache, _ = login.Open(filepath.Join(b.Dir, "login"), false)
	if _, ok := cache.User("bob"); !ok {
		t.Error("a new user isn't in the cache")
	}
	// Whether each group may read /log, for the CLI's rescue set with the core down (A-522): both
	// built-in groups may, by their path rules.
	for _, name := range []string{"alice", "bob"} {
		if u, _ := cache.User(name); u == nil || !u.ReadLog {
			t.Errorf("%s's group reads /log, and the cache says it doesn't: %+v", name, u)
		}
	}

	// The account files: the CLI as the shell, and * in shadow.
	passwd, _ := os.ReadFile(filepath.Join(b.Dir, "accounts", "passwd"))
	shadow, _ := os.ReadFile(filepath.Join(b.Dir, "accounts", "shadow"))
	if !strings.Contains(string(passwd), "alice:x:2000:2000:Flintwall user:") || !strings.Contains(string(passwd), ":/usr/bin/flint\n") {
		t.Errorf("passwd: %s", passwd)
	}
	if !strings.Contains(string(shadow), "alice:*:") || strings.Contains(string(shadow), "$argon2") {
		t.Errorf("shadow: %s", shadow)
	}
}

// A user's group decides what they may do, from the running config.
func TestGroupsDecidePermissions(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	addUser(t, b, root, "bob", "read", "", "192.0.2.0/24")
	addUser(t, b, root, "carol", "full", "", "192.0.2.0/24")
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "carol", F{"disabled": true})
	b.MustApply(root, c)

	alice, bob, carol, other := b.Engine.ActorFor("alice", uidOf(t, b, "alice")), b.Engine.ActorFor("bob", uidOf(t, b, "bob")),
		b.Engine.ActorFor("carol", uidOf(t, b, "carol")), b.Engine.ActorFor("daemon", 2)
	if !alice.CanWrite(fake.Link.Path) || !alice.Can(commit.PermShell) {
		t.Error("full can't write, or has no shell")
	}
	if !bob.CanRead(fake.Link.Path) || bob.CanWrite(fake.Link.Path) || bob.Can(commit.PermShell) || bob.Can(commit.PermCommit) {
		t.Error("read can do more than read")
	}
	if carol.CanRead(fake.Link.Path) || carol.Can(commit.PermRead) {
		t.Error("a disabled user can read")
	}
	if other.CanRead(fake.Link.Path) || other.CanWrite(fake.Link.Path) || other.Refused == "" {
		t.Error("another local account is served (A-1547)")
	}
	if r := b.Engine.ActorFor("root", 0); !r.CanWrite(system.UserPath) {
		t.Error("root isn't the administrator")
	}

	// The engine refuses, not just the helpers: bob's edit, against alice's as the control.
	bob.Session, alice.Session = b.Session("bob").Session, b.Session("alice").Session
	cb, err := b.Engine.NewCandidate(bob)
	if err == nil {
		_, _, err = b.Engine.Add(bob, cb.ID, fake.Link.Path, F{"name": "lan0"}, commit.Placement{})
	}
	if problemCode(err) != "E-PERM" {
		t.Errorf("a read user's edit: %v", err)
	}
	ca := b.Candidate(alice)
	if _, _, err := b.Engine.Add(alice, ca, fake.Link.Path, F{"name": "lan0"}, commit.Placement{}); err != nil {
		t.Errorf("a full user's edit: %v", err)
	}

	// Path rules are checked on their own, apart from the write permission: a group that may
	// write one path and only read the rest, as M7's own groups will be.
	ops := auth.Group{Name: "ops", Perms: map[string]bool{}}
	for _, s := range []string{"/:read", "/test/link:read,write"} {
		r, _ := auth.ParseRule(s)
		ops.Rules = append(ops.Rules, r)
	}
	scoped := testbox.Admin("ops")
	scoped.Allow = func(path, verb string) bool { return ops.Check(path, verb).Allowed }
	cs := b.Candidate(scoped)
	if _, _, err := b.Engine.Set(scoped, cs, "/test/daemon", "", F{"log-level": "debug"}, false); problemCode(err) != "E-PERM" {
		t.Errorf("a write outside the group's path rule: %v", err)
	}
	if _, _, err := b.Engine.Add(scoped, cs, fake.Link.Path, F{"name": "lan9"}, commit.Placement{}); err != nil {
		t.Errorf("a write inside it, the control: %v", err)
	}
	if scoped.CanRead("/test/tunnel") != true || scoped.CanWrite("/test/tunnel") {
		t.Error("CanRead and CanWrite don't follow the rules")
	}
}

// A-128: a commit that changes how management is reached needs a confirm.
func TestManagementChangesNeedAConfirm(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	addUser(t, b, root, "bob", "full", "", "198.51.100.0/24")
	alice := b.Engine.ActorFor("alice", uidOf(t, b, "alice"))
	alice.Session = b.Session("alice").Session

	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"port": []any{testbox.Num(2222)}})
	rep := b.Commit(root, c)
	if rep.Status != commit.StatusRefused || !hasCode(rep, "E-CONFIRM-1") {
		t.Fatalf("an ssh port change without a confirm: %s %v", rep.Status, rep.Problems)
	}
	dry := b.Commit(root, c, func(r *commit.Request) { r.DryRun = true })
	if dry.Status != commit.StatusOK || !hasCode(dry, "E-CONFIRM-1") {
		t.Errorf("a dry run should say so and carry on: %s %v", dry.Status, dry.Problems)
	}
	b.MustApply(root, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	if err := b.Engine.Confirm(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	// Your own allowed-address needs one; someone else's is the control.
	c = b.Candidate(alice)
	b.Set(alice, c, system.UserPath, "alice", F{"allowed-address": []any{"192.0.2.0/25"}})
	if rep := b.Commit(alice, c); rep.Status != commit.StatusRefused || !hasCode(rep, "E-CONFIRM-1") {
		t.Errorf("your own allowed-address: %s %v", rep.Status, rep.Problems)
	}
	b.Engine.Discard(alice, c)
	c = b.Candidate(alice)
	b.Set(alice, c, system.UserPath, "bob", F{"allowed-address": []any{"198.51.100.0/25"}})
	b.MustApply(alice, c)

	// Something else on the service, max-sessions, isn't how it's reached.
	c = b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"max-sessions": testbox.Num(5)})
	b.MustApply(root, c)

	// A rollback is the way back, and isn't held to it.
	rev, _ := b.Engine.Running()
	// It does take a user away here, and so wants that acknowledged (W-USER-2); a confirm it doesn't want.
	if rep, err := b.Engine.Rollback(context.Background(), root, rev-4, "back", []string{"W-USER-2"}, false); err != nil || rep.Status != commit.StatusApplied {
		t.Errorf("rollback across a port change: %v %+v", err, rep)
	}
}

func hasCode(rep *commit.Report, code string) bool {
	for _, p := range rep.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

// Safe mode needs a terminal, sessions are listed, and killing one ends it and what it
// started.
func TestSessions(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	script, err := b.Engine.NewSessionWith(root, commit.SessionOptions{Via: "ssh", Source: "::ffff:192.0.2.10", Declared: true})
	if err != nil {
		t.Fatal(err)
	}
	term, err := b.Engine.NewSessionWith(root, commit.SessionOptions{Via: "ssh", Source: "2001:db8::10", Interactive: true, Key: "SHA256:x", Declared: true})
	if err != nil {
		t.Fatal(err)
	}
	s := root
	s.Session = script.ID
	if _, err := b.Engine.SafeModeOn(context.Background(), s, commit.SafeModeOptions{}); err == nil {
		t.Fatal("safe mode came on in a session with no terminal")
	}
	s.Session = term.ID
	if _, err := b.Engine.SafeModeOn(context.Background(), s, commit.SafeModeOptions{}); err != nil {
		t.Fatalf("safe mode in a terminal: %v", err)
	}
	b.Engine.SafeModeOff(context.Background(), s)

	rows, err := b.Engine.ViewRows(context.Background(), root, system.SessionPath, nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	found := false
	for _, r := range rows {
		if r["id"] == script.ID && r["address"] == "192.0.2.10" {
			found = true
		}
	}
	if !found {
		t.Errorf("an IPv4-mapped source should show as IPv4: %v", rows)
	}

	done := b.Engine.SessionDone(term.ID)
	if _, err := b.Engine.RunAction(context.Background(), root, system.SessionPath, term.ID, "kill", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("kill didn't end the session")
	}
	if _, ok := b.Engine.SessionInfo(term.ID); ok {
		t.Fatal("a killed session is still listed")
	}
	if _, ok := b.Engine.SessionInfo(script.ID); !ok {
		t.Fatal("killing one session ended another")
	}
	if !b.HasAudit("session.kill") {
		t.Error("the kill isn't in the audit log")
	}

	// max-sessions counts SSH logins the login helper recorded: one more than the limit is refused. A
	// session that only says it is SSH isn't one.
	logins := withLogins(b)
	b.Restart()
	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"max-sessions": testbox.Num(1)})
	b.MustApply(root, c)
	sshAs := func(pid int) error {
		a := root
		a.PID = pid
		logins[pid] = login.SessionRecord{User: "root", Channel: login.ChannelSSH, From: "192.0.2.11", Method: "publickey"}
		_, err := b.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Source: "192.0.2.11", Declared: true})
		return err
	}
	if err := sshAs(4001); err != nil {
		t.Fatalf("the first SSH session under max-sessions=1: %v", err)
	}
	if err := sshAs(4002); err == nil {
		t.Error("a second SSH session over max-sessions=1")
	}
	if _, err := b.Engine.NewSessionWith(root, commit.SessionOptions{Via: "console", Declared: true}); err != nil {
		t.Errorf("a console session isn't an SSH session: %v", err)
	}
}

// Removing the last administrator while other users remain is refused.
func TestLastAdministrator(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	addUser(t, b, root, "bob", "read", "", "192.0.2.0/24")
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "alice", F{"group": "read"})
	if rep := b.Commit(root, c); rep.Status != commit.StatusRejected || !hasCode(rep, "E-USER-4") {
		t.Errorf("demoting the last administrator: %s %v", rep.Status, rep.Problems)
	}
	b.Engine.Discard(root, c)
	addUser(t, b, root, "carol", "full", "", "192.0.2.0/24")
	c = b.Candidate(root)
	b.Set(root, c, system.UserPath, "alice", F{"group": "read"})
	b.MustApply(root, c)
}

// T-SAFE-8 through the engine: a commit that would cut the session making it raises W-FW-38,
// which needs a confirm (A-128), and with one needs no acknowledge as well (A-180). address-family
// is on A-128's list as well (A-317), so each commit here has a confirm, and what's checked is the
// lockout warning: from an IPv4 session it's raised, and from an IPv6 one, the control, it isn't.
func TestLockoutNeedsAConfirm(t *testing.T) {
	b := testbox.New(t)
	session := func(src, local string) commit.Actor {
		a := testbox.Admin("root")
		s, err := b.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Source: src, Local: local, Auth: "publickey", Declared: true})
		if err != nil {
			t.Fatal(err)
		}
		a.Session, a.Via, a.Source, a.Local, a.Auth = s.ID, "ssh", s.Source, s.Local, s.Auth
		return a
	}
	v4, v6 := session("192.0.2.10", "192.0.2.1:22"), session("2001:db8:1::10", "[2001:db8:1::1]:22")
	c := b.Candidate(v4)
	b.Set(v4, c, system.SSHServicePath, "", F{"address-family": "inet6"})
	rep := b.Commit(v4, c)
	if rep.Status != commit.StatusRefused || !hasCode(rep, "W-FW-38") || !hasCode(rep, "E-CONFIRM-1") {
		t.Fatalf("from IPv4: %s %v", rep.Status, rep.Problems)
	}
	b.MustApply(v4, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	if err := b.Engine.Confirm(context.Background(), v4); err != nil {
		t.Fatal(err)
	}
	confirmed := func(r *commit.Request) { r.Confirm = 5 * time.Minute }
	c = b.Candidate(v6)
	b.Set(v6, c, system.SSHServicePath, "", F{"address-family": "any"})
	b.MustApply(v6, c, confirmed)
	if err := b.Engine.Confirm(context.Background(), v6); err != nil {
		t.Fatal(err)
	}
	c = b.Candidate(v6)
	b.Set(v6, c, system.SSHServicePath, "", F{"address-family": "inet6"})
	if rep := b.Commit(v6, c); rep.Status != commit.StatusRefused || !hasCode(rep, "E-CONFIRM-1") || hasCode(rep, "W-FW-38") {
		t.Errorf("from IPv6, which inet6 keeps, with no confirm: the confirm alone is asked for (A-317): %s %v", rep.Status, rep.Problems)
	}
	if rep := b.MustApply(v6, c, confirmed); hasCode(rep, "W-FW-38") {
		t.Errorf("from IPv6, which inet6 keeps: %v", rep.Problems)
	}
	if err := b.Engine.Confirm(context.Background(), v6); err != nil {
		t.Fatal(err)
	}
}
