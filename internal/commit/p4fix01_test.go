package commit_test

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// hostileSecret is the 20 bytes a hostile file's enrolment holds.
var hostileSecret = []byte("hostile-secret-20by!")

// withHostileTOTP seals a copy of a backup whose enrolment of alice has a secret of the attacker's choosing.
func withHostileTOTP(t *testing.T, data []byte) []byte {
	t.Helper()
	return reseal(t, data, func(p *backup.Personal) {
		var tb struct {
			Records map[string]map[string]any `json:"records"`
			Secrets map[string][]byte         `json:"secrets"`
		}
		if err := json.Unmarshal(p.TOTP, &tb); err != nil {
			t.Fatal(err)
		}
		// Under a reference of its own: the store never replaces a value under a reference it holds.
		const ref = "secret:01M7YFMSJCYXYGTKJ5AHMJRRZ0"
		tb.Records["alice"]["secret"] = ref
		tb.Secrets = map[string][]byte{ref: hostileSecret}
		out, err := json.Marshal(tb)
		if err != nil {
			t.Fatal(err)
		}
		p.TOTP = out
	})
}

// codeOK says whether a password login of alice, from source, is let in by the code of secret. Each
// call lets the clock past the pause a wrong code costs and past the step of the last code taken.
func (x *totpBox) codeOK(source string, secret []byte) bool {
	x.t.Helper()
	x.Clock.Advance(10 * time.Minute)
	p := x.login(source, "password")
	return x.Engine.VerifySecondFactor(p, refTOTP(secret, x.Clock.Now().Unix(), 6)) == nil
}

// Restore-personal is one more way to write a user's second factor, so it takes the check every
// other write of one takes. A group holding only commit, backup-secrets and write on the backup can't put
// a secret of its choosing on a user in full, and an API token can't at all. Controls: root's restore of the
// same file works, and the refused restore left the user's own authenticator working.
// T-USER-2 names this test.
func TestRestorePersonalFollowsTheEscalationRule(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := testbox.Admin("root")
	addGroup(t, x.Box, F{"name": "bk", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit", "backup-secrets"), "login-channels": strs("ssh", "api")})
	addUser(t, x.Box, root, "olga", "bk", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	olga := x.Engine.ActorFor("olga", uidOf(t, x.Box, "olga"))
	data, _, err := x.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	hostile := withHostileTOTP(t, data)

	_, err = x.Engine.RestorePersonal(olga, bytes.NewReader(hostile), bakPass)
	if problemCodeOf(err) != "E-GROUP-5" {
		t.Fatalf("olga's restore of a full user's enrolment: %v", err)
	}
	for _, src := range []string{"2001:db8:1::10", "192.0.2.9"} {
		if x.codeOK(src, hostileSecret) {
			t.Errorf("%s: the hostile secret was taken after a refused restore", src)
		}
		if !x.codeOK(src, x.secret) {
			t.Errorf("%s: alice's own authenticator stopped working after a refused restore", src)
		}
	}
	tok := olga
	tok.Via, tok.Token = "api", "olga/x"
	if _, err := x.Engine.RestorePersonal(tok, bytes.NewReader(hostile), bakPass); problemCodeOf(err) != "E-USER-7" {
		t.Errorf("a token's restore: %v", err)
	}
	// A user's own enrolment is theirs: alice, who holds everything, restores her own file.
	own, err := x.Engine.RestorePersonal(x.alice(), bytes.NewReader(data), bakPass)
	if err != nil {
		t.Fatalf("control: alice's restore of her own enrolment: %v", err)
	}
	if own["totp"] != 1 || own["recovery-codes"] != 10 {
		t.Errorf("the result doesn't say what came back: %v", own)
	}
	if users, _ := own["totp-users"].([]string); len(users) != 1 || users[0] != "alice" {
		t.Errorf("totp-users: %v", own["totp-users"])
	}
	// The control for the deny: root's restore of the hostile file works, and then its secret is the one.
	if _, err := x.Engine.RestorePersonal(root, bytes.NewReader(hostile), bakPass); err != nil {
		t.Fatalf("control: root's restore: %v", err)
	}
	if !x.codeOK("2001:db8:1::10", hostileSecret) {
		t.Error("control: root's restore did not take")
	}
}

// A rename is a change of how a user logs in. A lesser user-admin can't rename a user in full
// (control: the same person's rename of a user in a group no greater than theirs works), and a rename that
// is made keeps the enrolment, which follows the row (control: before the rename it is there).
func TestRenameDoesNotStripASecondFactor(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := testbox.Admin("root")
	addGroup(t, x.Box, F{"name": "admins", "path-rules": strs("/system/user:read,write", "/test/link:read,write"), "permissions": strs("commit", "user-admin"), "login-channels": strs("ssh", "api")})
	addUser(t, x.Box, root, "ann", "admins", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	addGroup(t, x.Box, F{"name": "peers", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	addUser(t, x.Box, root, "bob", "peers", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	ann := x.Engine.ActorFor("ann", uidOf(t, x.Box, "ann"))
	rename := func(a commit.Actor, from, to string) string {
		c := x.Candidate(a)
		defer x.Engine.Discard(a, c)
		if _, _, err := x.Engine.Set(a, c, system.UserPath, from, F{"name": to}, false); err != nil {
			return "set: " + err.Error()
		}
		for _, p := range x.Commit(a, c).Problems {
			if p.Severity == schema.SevError {
				return p.Code
			}
		}
		return ""
	}
	if !x.Engine.TOTPEnrolled("alice") {
		t.Fatal("setup: alice is not enrolled")
	}
	if code := rename(ann, "alice", "alicia"); code != "E-GROUP-5" {
		t.Errorf("ann's rename of alice: %q, want E-GROUP-5", code)
	}
	if !x.Engine.TOTPEnrolled("alice") {
		t.Error("the refused rename took alice's enrolment")
	}
	if code := rename(ann, "bob", "bob2"); code != "" {
		t.Errorf("control: ann's rename of bob: %q", code)
	}
	// Root may rename alice, and the enrolment goes with her.
	if code := rename(root, "alice", "alicia"); code != "" {
		t.Fatalf("root's rename of alice: %q", code)
	}
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("the old name still has the enrolment")
	}
	if !x.Engine.TOTPEnrolled("alicia") {
		t.Fatal("the renamed user has no enrolment: the rename took her second factor")
	}
}

// At login, both families: a password login of the renamed user asks for a code.
func TestRenamedUserIsStillAskedForACode(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	ask := func(name, src string) string {
		a := x.loginAs(name, login.SessionRecord{User: name, Channel: login.ChannelSSH, From: src, Method: login.MethodPassword},
			commit.SessionOptions{Via: "ssh", Source: src, Auth: login.MethodPassword})
		return x.Engine.SecondFactor(a.Session)
	}
	for _, src := range []string{"2001:db8:1::10", "192.0.2.9"} {
		if ask("alice", src) != commit.SecondFactorWanted {
			t.Fatalf("control: alice isn't asked for a code from %s", src)
		}
	}
	root := testbox.Admin("root")
	c := x.Candidate(root)
	x.Set(root, c, system.UserPath, "alice", F{"name": "alicia"})
	x.MustApply(root, c)
	for _, src := range []string{"2001:db8:1::10", "192.0.2.9"} {
		if ask("alicia", src) != commit.SecondFactorWanted {
			t.Errorf("a password login of the renamed user from %s asks for no code", src)
		}
	}
}

// A new user of a name takes nothing of the earlier user's enrolment: not when one commit
// removes the old and adds the new, and not when the new is added later. Control: a commit that changes
// nothing of alice's leaves her enrolment.
func TestNewUserOfAReusedNameHasNoEnrolment(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := testbox.Admin("root")
	c := x.Candidate(root)
	x.Set(root, c, system.UserPath, "alice", F{"allowed-address": strs("198.51.100.0/24", "2001:db8::/32")})
	x.MustApply(root, c)
	if !x.Engine.TOTPEnrolled("alice") {
		t.Fatal("control: a commit that left alice alone took her enrolment")
	}
	// One commit removes her and gives the name to someone new.
	c = x.Candidate(root)
	if _, err := x.Engine.Remove(root, c, system.UserPath, "alice"); err != nil {
		t.Fatal(err)
	}
	pw := newPassword(t)
	knownPasswords.Store(x.Dir+"/alice", pw)
	x.Add(root, c, system.UserPath, F{"name": "alice", "group": "full", "password": pw, "allowed-address": strs("192.0.2.0/24")})
	x.MustApply(root, c)
	if x.Engine.TOTPEnrolled("alice") {
		t.Fatal("the new alice inherited the old one's enrolment")
	}
	// Removed and added in two commits: the enrolment goes with the first.
	x.enrolAs("alice")
	if !x.Engine.TOTPEnrolled("alice") {
		t.Fatal("control: the new alice can enrol")
	}
	c = x.Candidate(root)
	if _, err := x.Engine.Remove(root, c, system.UserPath, "alice"); err != nil {
		t.Fatal(err)
	}
	x.MustApply(root, c)
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("the enrolment outlived its user's removal")
	}
	addUser(t, x.Box, root, "alice", "full", newPassword(t), "192.0.2.0/24")
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("the user added after the removal inherited the enrolment")
	}
}

// On a pair: an enrolment the peer holds for another user of the name is not taken. Controls:
// the same record for the row this box has is taken, and so is one from a peer that sends no row id.
func TestMergeEnrolmentsTakesOnlyTheSameRow(t *testing.T) {
	x := newTOTPBox(t)
	y := newTOTPBox(t)
	x.enrol()
	data, _, err := x.Engine.EnrolmentSync()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"user-id"`) {
		t.Fatal("the sync carries no row id")
	}
	if n, _ := y.Engine.MergeEnrolments(data); n != 0 || y.Engine.TOTPEnrolled("alice") {
		t.Fatalf("an enrolment for another row was taken (%d)", n)
	}
	if n, err := y.Engine.MergeEnrolments(forRowOf(t, data, y.Box, "alice")); err != nil || n != 1 {
		t.Fatalf("control: the same row's enrolment: %d, %v", n, err)
	}
	z := newTOTPBox(t)
	if n, err := z.Engine.MergeEnrolments(forRowOf(t, data, nil, "")); err != nil || n != 1 {
		t.Fatalf("control: a peer with no row ids: %d, %v", n, err)
	}
}

// A shell follows the row, not the name. Removing a user and adding another of the same name,
// with shell, in one commit ends the removed user's shell. Control: a commit that changes nothing of the
// user's leaves it.
func TestShellOfAReplacedUserEnds(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	c0 := b.Candidate(root)
	b.Add(root, c0, system.GroupPath, F{"name": "shellers", "path-rules": strs("/test/link:read,write"), "permissions": strs("shell", "commit")})
	b.MustApply(root, c0, func(r *commit.Request) { r.Acknowledge = []string{"W-GROUP-2"} })
	addUser(t, b, root, "carol", "shellers", "", "192.0.2.0/24")
	a := b.Engine.ActorFor("carol", uidOf(t, b, "carol"))
	s, err := b.Engine.NewSession(a)
	if err != nil {
		t.Fatal(err)
	}
	a.Session = s.ID
	id, err := commit.ChildSessionForTest(b.Engine, a, s.ID, "shell")
	if err != nil {
		t.Fatal(err)
	}
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "carol", F{"allowed-address": strs("198.51.100.0/24")})
	b.MustApply(root, c)
	if !b.Engine.SessionValid("carol", id) {
		t.Fatal("control: a commit that left carol alone ended her shell")
	}
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.UserPath, "carol"); err != nil {
		t.Fatal(err)
	}
	b.Add(root, c, system.UserPath, F{"name": "carol", "group": "shellers", "allowed-address": strs("192.0.2.0/24")})
	b.MustApply(root, c)
	if b.Engine.SessionValid("carol", id) {
		t.Error("the removed carol's shell outlived her replacement")
	}
}

func base32NoPad(s string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

// forRowOf rewrites a sync's row ids to the ones box has for the users, as they are on a real pair,
// whose boxes share one tree and so its ids; with a nil box it drops them, as a peer from before the field.
func forRowOf(t *testing.T, data []byte, b *testbox.Box, user string) []byte {
	t.Helper()
	var set struct {
		Records map[string]map[string]any `json:"records"`
		Secrets map[string]any            `json:"secrets"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	for u, r := range set.Records {
		delete(r, "user-id")
		if b != nil {
			_, cfg := b.Engine.Running()
			for _, row := range cfg.Rows(system.UserPath) {
				if row.Get("name").Str() == u {
					r["user-id"] = row.ID
				}
			}
		}
	}
	out, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An enrolment left under a name with no row (by a crash, or a file from before enrolments
// followed their rows) is not given to a new user of that name. Control: a user whose name was never
// left an enrolment has none, and the left one is there before the user is added.
func TestNewRowDoesNotTakeAStrayEnrolment(t *testing.T) {
	x := newTOTPBox(t)
	root := testbox.Admin("root")
	if err := commit.LeaveEnrolmentForTest(x.Engine, "ghost"); err != nil {
		t.Fatal(err)
	}
	if !x.Engine.TOTPEnrolled("ghost") {
		t.Fatal("setup: the stray enrolment isn't there")
	}
	addUser(t, x.Box, root, "ghost", "full", newPassword(t), "192.0.2.0/24")
	if x.Engine.TOTPEnrolled("ghost") {
		t.Error("a new user took the enrolment left under their name")
	}
	addUser(t, x.Box, root, "other", "full", newPassword(t), "192.0.2.0/24")
	if x.Engine.TOTPEnrolled("other") {
		t.Error("control: a user with no enrolment left has one")
	}
}
