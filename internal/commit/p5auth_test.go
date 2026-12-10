package commit_test

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// p5Token makes a token row for user, as root, and returns its actor as a request from src would get it.
func (x *credBox) p5Token(name, user, src string, scope []any, perms ...string) commit.Actor {
	x.T.Helper()
	c := x.Candidate(x.root)
	_, info, err := x.Engine.Add(x.root, c, system.TokenPath, F{"name": name, "user": user, "scope": scope,
		"permissions": strs(perms...), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
	if err != nil {
		x.T.Fatal(err)
	}
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	a, err := x.Engine.TokenActor(info.Revealed[0].Value, src, "")
	if err != nil {
		x.T.Fatalf("token %s: %v", name, err)
	}
	return a
}

// A token that holds user-admin can't change how its own user logs in by a config row, as it can't
// by the action. Deny: its own user's password, an SSH key for its own user and a token of its own user,
// each E-USER-7. Control: the same three changes for another user in a group the token holds, which are
// taken (A-2753), and the person (ann) changing her own token, which a person may (SECUSER-3). Both families.
func TestP5TokenCantChangeItsOwnUsersLogin(t *testing.T) {
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			adm := x.p5Token("adm", "ann", src, strs("/system/user:read,write", "/test/link:read,write"), "commit", "user-admin")
			deny := map[string]string{
				"own password": x.code(adm, x.set(adm, system.UserPath, "ann", F{"password": "Correct-Horse-9-Battery"})),
				"own SSH key":  x.code(adm, x.add(adm, system.SSHKeyPath, F{"user": "ann", "key": sshKeyA})),
				"own token": x.code(adm, x.add(adm, system.TokenPath, F{"name": "wider", "user": "ann", "scope": strs("/system/user:read,write"),
					"permissions": strs("commit"), "expires": "unlimited", "allowed-from": strs("192.0.2.0/24")})),
			}
			for what, got := range deny {
				if !strings.Contains(got, "E-USER-7") {
					t.Errorf("%s by the token: %q, want E-USER-7", what, got)
				}
			}
			if _, cfg := x.Engine.Running(); len(cfg.Rows(system.SSHKeyPath)) != 0 {
				t.Errorf("a refused key was stored")
			}
			// Controls: the same changes for bob, whose group the token's scope and group both hold.
			if got := x.code(adm, x.set(adm, system.UserPath, "bob", F{"password": "Correct-Horse-9-Battery"})); got != "" {
				t.Errorf("control: bob's password by the token: %q", got)
			}
			if got := x.code(adm, x.add(adm, system.SSHKeyPath, F{"user": "bob", "key": sshKeyB})); got != "" {
				t.Errorf("control: bob's SSH key by the token: %q", got)
			}
			if got := x.code(adm, x.add(adm, system.TokenPath, F{"name": "bobs", "user": "bob", "scope": strs("/test/link:read"),
				"permissions": strs("commit"), "allowed-from": strs("192.0.2.0/24")})); got != "" {
				t.Errorf("control: bob's token by the token: %q", got)
			}
			// ann herself, a person, still makes her own token.
			if got := x.code(x.ann, x.add(x.ann, system.TokenPath, F{"name": "mine", "user": "ann", "scope": strs("/test/link:read"),
				"allowed-from": strs("192.0.2.0/24")})); got != "" {
				t.Errorf("control: ann's own token by ann: %q", got)
			}
		})
	}
}

// A-2810: a token that holds user-admin gives no more than both its user's group and its own scope.
// fay is in full; her token is scoped to /system/user and holds no shell. Deny: it makes a user in full (with
// shell and dns-raw), and a user in peers (write on /test/link, which its scope lacks). Control: with
// /test/link in its scope the user in peers is taken; the token with the scope and the same group makes a
// token for that user too.
func TestP5TokenGivesNoMoreThanItself(t *testing.T) {
	x := newCredBox(t)
	narrow := x.p5Token("narrow", "fay", "192.0.2.6", strs("/system/user:read,write"), "commit", "user-admin")
	wide := x.p5Token("wide", "fay", "192.0.2.7", strs("/system/user:read,write", "/test/link:read,write"), "commit", "user-admin")
	newUser := func(a commit.Actor, name, group string) string {
		return x.code(a, x.add(a, system.UserPath, F{"name": name, "group": group, "password": "Correct-Horse-9-Battery",
			"allowed-address": strs("192.0.2.0/24")}))
	}
	if got := newUser(narrow, "eve", "full"); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a user in full by a token of fay's: %q, want E-GROUP-5", got)
	}
	if got := newUser(wide, "eve", "full"); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a user in full by the wider token (it holds no shell): %q, want E-GROUP-5", got)
	}
	if got := newUser(narrow, "gus", "peers"); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a user in peers by the token whose scope lacks /test/link: %q, want E-GROUP-5", got)
	}
	if _, cfg := x.Engine.Running(); len(cfg.Rows(system.UserPath)) != 3 {
		t.Errorf("a refused user was stored: %d users", len(cfg.Rows(system.UserPath)))
	}
	if got := newUser(wide, "gus", "peers"); got != "" {
		t.Errorf("control: a user in peers by the token whose scope has /test/link: %q", got)
	}
	// A token row for a user in peers: the row's own scope may not be wider than the token's.
	over := F{"name": "over", "user": "bob", "scope": strs("/ip:read,write"), "allowed-from": strs("192.0.2.0/24")}
	if got := x.code(wide, x.add(wide, system.TokenPath, over)); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a token row wider than the token: %q, want E-GROUP-5", got)
	}
	ok := F{"name": "ok", "user": "bob", "scope": strs("/test/link:read"), "allowed-from": strs("192.0.2.0/24")}
	if got := x.code(wide, x.add(wide, system.TokenPath, ok)); got != "" {
		t.Errorf("control: a token row inside the token: %q", got)
	}
	// The person fay, in full, is unaffected by the token rule.
	if got := x.code(x.fay, x.add(x.fay, system.UserPath, F{"name": "hal", "group": "full", "password": "Correct-Horse-9-Battery",
		"allowed-address": strs("192.0.2.0/24")})); got != "" {
		t.Errorf("control: fay's own user in full: %q", got)
	}
}

// A-3041: a group gives more when its members may log in on a channel the giver's group lacks, or
// without the second factor the giver's group requires. ann's group (admins) is ssh and api, so a group with
// web is refused and one with ssh is taken; once admins requires a code, a group that doesn't is refused and
// one that does is taken. A user put in such a group, and a user's credential action, are held to the same.
func TestP5EscalationComparesChannelsAndSecondFactor(t *testing.T) {
	x := newCredBox(t)
	grp := func(name string, channels []any, totp bool) string {
		return x.code(x.ann, x.add(x.ann, system.GroupPath, F{"name": name, "path-rules": strs("/test/link:read,write"),
			"permissions": strs("commit"), "login-channels": channels, "totp-required": totp}))
	}
	if got := grp("wide", strs("ssh", "web", "console", "api"), false); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a group with channels ann's lacks: %q, want E-GROUP-5", got)
	}
	if got := grp("narrow", strs("ssh"), false); got != "" {
		t.Errorf("control: a group with a subset of ann's channels: %q", got)
	}
	if got := grp("same", strs("ssh", "api"), false); got != "" {
		t.Errorf("control: a group with ann's channels: %q", got)
	}
	// admins now requires a second factor.
	if got := x.code(x.root, x.set(x.root, system.GroupPath, "admins", F{"totp-required": true})); got != "" {
		t.Fatalf("setting totp-required on admins: %q", got)
	}
	if got := grp("nocode", strs("ssh"), false); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a group with no second factor under one that requires it: %q, want E-GROUP-5", got)
	}
	if got := grp("code", strs("ssh"), true); got != "" {
		t.Errorf("control: a group that requires the code too: %q", got)
	}
	// A user's group: bob's group is peers (ssh, api); ann may put him in narrow-ssh but not in a group
	// with the console.
	if got := x.code(x.root, x.add(x.root, system.GroupPath, F{"name": "consolers", "path-rules": strs("/test/link:read,write"),
		"permissions": strs("commit"), "login-channels": strs("console", "ssh"), "totp-required": true})); got != "" {
		t.Fatalf("root's group: %q", got)
	}
	if got := x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"group": "consolers"})); !strings.Contains(got, "E-GROUP-5") {
		t.Errorf("a user moved into a group with the console: %q, want E-GROUP-5", got)
	}
	if got := x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"group": "code"})); got != "" {
		t.Errorf("control: a user moved into a group inside ann's: %q", got)
	}
	// The action path: set-password on a user whose group has the console.
	if got := x.code(x.root, x.set(x.root, system.UserPath, "bob", F{"group": "consolers"})); got != "" {
		t.Fatalf("root moves bob: %q", got)
	}
	if err := x.run(x.ann, "bob", "set-password", F{"password": "Correct-Horse-9-Battery"}); problemCodeOf(err) != "E-GROUP-5" {
		t.Errorf("set-password on a user whose group has the console: %v, want E-GROUP-5", err)
	}
	if err := x.run(x.root, "bob", "set-password", F{"password": "Correct-Horse-9-Battery"}); err != nil {
		t.Errorf("control: root's set-password: %v", err)
	}
}

// A person's own password is changed by set-password, which asks for the current password, and not
// by a config row; and a web session doesn't change its own user's SSH keys. Deny: ann's password by a
// config write, and her key from a web session. Control: the same by set-password with the current password,
// her key from an SSH session, her other fields, and another user's password by ann.
func TestP5OwnLoginIsNotChangedByConfigRows(t *testing.T) {
	x := newCredBox(t)
	web := x.ann
	web.Via = "web"
	if got := x.code(web, x.set(web, system.UserPath, "ann", F{"password": "Correct-Horse-9-Battery"})); !strings.Contains(got, "E-USER-8") {
		t.Errorf("own password by a config write: %q, want E-USER-8", got)
	}
	if got := x.code(web, x.add(web, system.SSHKeyPath, F{"user": "ann", "key": sshKeyA})); !strings.Contains(got, "E-USER-8") {
		t.Errorf("own key from a web session: %q, want E-USER-8", got)
	}
	if _, cfg := x.Engine.Running(); len(cfg.Rows(system.SSHKeyPath)) != 0 {
		t.Errorf("a refused key was stored")
	}
	ssh := x.ann
	ssh.Via = "ssh"
	if got := x.code(ssh, x.add(ssh, system.SSHKeyPath, F{"user": "ann", "key": sshKeyA})); got != "" {
		t.Errorf("control: own key from an SSH session: %q", got)
	}
	if got := x.code(web, x.set(web, system.UserPath, "ann", F{"totp-required": true})); got != "" {
		t.Errorf("control: another field of her own row: %q", got)
	}
	if got := x.code(web, x.set(web, system.UserPath, "bob", F{"password": "Correct-Horse-9-Battery"})); got != "" {
		t.Errorf("control: bob's password by ann: %q", got)
	}
	// The action asks for the current password, and takes the right one.
	if err := x.run(web, "ann", "set-password", F{"password": "Correct-Horse-9-Battery"}); problemCodeOf(err) != "E-USER-8" {
		t.Errorf("set-password with no current password: %v, want E-USER-8", err)
	}
	if err := x.run(web, "ann", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": x.pw["ann"]}); err != nil {
		t.Errorf("control: set-password with the current password: %v", err)
	}
	// fay is in full, with every permission and no path limit: the rule holds for her too.
	if got := x.code(x.fay, x.set(x.fay, system.UserPath, "fay", F{"password": "Correct-Horse-9-Battery"})); !strings.Contains(got, "E-USER-8") {
		t.Errorf("fay's own password by a config write: %q, want E-USER-8", got)
	}
	if got := x.code(x.root, x.set(x.root, system.UserPath, "fay", F{"password": "Correct-Horse-9-Battery"})); got != "" {
		t.Errorf("control: root sets fay's password: %q", got)
	}
}

// A named secret's status and a write that names a stored reference read what was kept of each
// revision. Past the first read of the retained revisions, neither decodes a snapshot (60 revisions, more
// than the 32 the config cache holds, so the old way decoded them again on every read). The answers are
// still right: the secret was changed in the middle of the history, and a reference from history is taken
// while one nobody stored is refused.
func TestP5HistoryWalksDecodeNothing(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	addSecret(t, b, "db", "status-value-001", "/test/vault")
	for i := 0; i < 60; i++ {
		c := b.Candidate(root)
		b.Set(root, c, system.SecretPath, "db", F{"value": fmt.Sprintf("status-value-%03d", i+2)})
		b.MustApply(root, c)
	}
	status := func() map[string]any {
		st, err := b.Engine.RowStatus(context.Background(), root, system.SecretPath, "db")
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	first := status()
	if n, _ := first["held-by-history"].(int); n < 30 {
		t.Fatalf("held-by-history after 60 changes: %v", first["held-by-history"])
	}
	c := b.Candidate(root)
	before := commit.SnapshotDecodes(b.Engine)
	for i := 0; i < 3; i++ {
		if got := status()["held-by-history"]; got != first["held-by-history"] {
			t.Errorf("held-by-history changed from %v to %v with nothing committed", first["held-by-history"], got)
		}
	}
	afterStatus := commit.SnapshotDecodes(b.Engine) - before
	// A reference nobody stored: refused, and found nowhere without decoding.
	if _, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "x", "token": F{"secret-ref": "secret:0000000000000000"}}, commit.Placement{}); err == nil {
		t.Error("a reference to nothing was taken")
	}
	if afterStatus != 0 {
		t.Errorf("three status reads decoded %d snapshots, want 0", afterStatus)
	}
	// The write may read the candidate's own base once; it walks no history.
	if d := commit.SnapshotDecodes(b.Engine) - before; d > 1 {
		t.Errorf("a refused reference decoded %d snapshots, want at most the candidate's own", d)
	}
}

// The audit read's limit counts what the actor is shown. Entries about paths the actor can't read are
// first in the log; a reader allowed only the audit log's own path, asking for 2, gets 2 (the control: root
// gets the first 2 of the same read, which are not the ones the reader sees).
func TestP5AuditLimitCountsWhatTheActorMayRead(t *testing.T) {
	x := newCredBox(t)
	last := func() int64 { a := x.Audit(); return a[len(a)-1].Seq }
	after := last()
	for i := 0; i < 3; i++ {
		if err := x.run(x.root, "bob", "set-password", F{"password": fmt.Sprintf("Correct-Horse-9-Battery-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	reader := operator("auditor", "/system/logging/audit")
	for i := 0; i < 3; i++ {
		if _, err := x.Engine.RunAction(context.Background(), x.root, system.AuditPath, "", "export", F{"event": "none"}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := x.Engine.AuditEntriesFiltered(reader, store.AuditFilter{After: after, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("the reader got %d entries, want 2: %v", len(got), got)
	}
	for _, en := range got {
		if en.Path != "" && !strings.HasPrefix(en.Path, system.AuditPath) {
			t.Errorf("the reader was shown an entry about %q", en.Path)
		}
	}
	all, _ := x.Engine.AuditEntriesFiltered(x.root, store.AuditFilter{After: after, Limit: 2})
	if len(all) != 2 || all[1].Seq == got[1].Seq {
		t.Errorf("control: root's first two %v and the reader's %v are the same entries", all, got)
	}
}

// An export holds at most a size in one reply and says where to go on from; going on with after
// gives the same entries as one export that is not cut.
func TestP5AuditExportIsBounded(t *testing.T) {
	x := newCredBox(t)
	for i := 0; i < 6; i++ {
		if err := x.run(x.root, "bob", "set-password", F{"password": fmt.Sprintf("Correct-Horse-9-Battery-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	whole, err := x.Engine.RunAction(ctx, x.root, system.AuditPath, "", "export", F{"event": "user.set-password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, cut := whole["next-after"]; cut || whole["entries"] != 6 {
		t.Fatalf("control: the uncut export: %v", whole)
	}
	defer commit.SetAuditExportMax(1)()
	var lines []string
	after := 0
	for round := 0; round < 20; round++ {
		args := F{"event": "user.set-password", "after": after}
		res, err := x.Engine.RunAction(ctx, x.root, system.AuditPath, "", "export", args)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res["entries"].(int); n != 1 {
			t.Fatalf("round %d held %v entries, want 1 at a limit of one byte", round, res["entries"])
		}
		lines = append(lines, strings.Split(strings.TrimSuffix(string(fetchFile(t, x.Engine, x.root, res)), "\n"), "\n")...)
		next, more := res["next-after"].(int64)
		if !more {
			break
		}
		after = int(next)
	}
	if got, want := strings.Join(lines, "\n")+"\n", string(fetchFile(t, x.Engine, x.root, whole)); got != want {
		t.Errorf("the pieces of a cut export differ from the whole:\n%s\nwant\n%s", got, want)
	}
}

// The current-password check has two places beside the web login's, and one user holds one. Deny:
// with both places held a check that would pass is refused E-RATE after the wait, and a second request of a
// user whose check is already running is refused at once. Control: with the places free the same request
// succeeds, and a different user is not held back by the first's place.
func TestP5CurrentPasswordChecksAreBounded(t *testing.T) {
	x := newCredBox(t)
	defer commit.SetPasswordCheckWait(20 * time.Millisecond)()
	args := func(user string) F {
		return F{"password": "Correct-Horse-9-Battery", "current-password": x.pw[user]}
	}
	release := commit.HoldPasswordChecks(x.Engine, commit.PasswordChecks, "")
	if err := x.run(x.ann, "ann", "set-password", args("ann")); problemCodeOf(err) != "E-RATE" {
		t.Errorf("with every place held: %v, want E-RATE", err)
	}
	release()
	releaseUser := commit.HoldPasswordChecks(x.Engine, 0, "ann")
	if err := x.run(x.ann, "ann", "set-password", args("ann")); problemCodeOf(err) != "E-RATE" {
		t.Errorf("with ann's own check running: %v, want E-RATE", err)
	}
	if err := x.run(x.bob, "bob", "set-password", args("bob")); err != nil {
		t.Errorf("control: bob while ann's check is running: %v", err)
	}
	releaseUser()
	if err := x.run(x.ann, "ann", "set-password", args("ann")); err != nil {
		t.Errorf("control: ann with the places free: %v", err)
	}
	// Nothing leaks: after all of that, both places and every user are free again.
	for i := 0; i < commit.PasswordChecks+1; i++ {
		if err := x.run(x.bob, "bob", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": "Correct-Horse-9-Battery"}); err != nil && problemCodeOf(err) == "E-RATE" {
			t.Errorf("a place was not given back: %v", err)
		}
	}
}

// A wrong code at confirm-totp is counted from the session's source, paced and locked out as one at
// a login is, and an enrolment that waits too long is dropped. Deny: with the right code held back, wrong
// codes reach the lockout (the threshold's worth), after which even the right code is refused from that
// source; a code after the wait is refused and the pending secret is gone. Control: a right code in time,
// from a source that has not been counted, is taken. Both families.
func TestP5ConfirmTOTPCountsWrongCodesAndExpires(t *testing.T) {
	for _, src := range []string{"192.0.2.9", "2001:db8:1::9"} {
		t.Run(src, func(t *testing.T) {
			a := newTOTPBox(t)
			sess := a.login(src, "publickey")
			start := func() {
				out, err := a.action(sess, "enrol-totp", nil)
				if err != nil {
					t.Fatal(err)
				}
				sec, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
				a.secret = sec
			}
			confirm := func(code string) error {
				_, err := a.action(sess, "confirm-totp", map[string]any{"code": code})
				return err
			}
			start()
			pauses := len(a.Pauses.Asked())
			for i := 0; i < 5; i++ {
				if err := confirm("000000"); err == nil {
					t.Fatal("a wrong code was taken")
				}
			}
			if got := len(a.Pauses.Asked()) - pauses; got < 5 {
				t.Errorf("five wrong codes paused %d times", got)
			}
			// The threshold is five by default: the right code is now refused from this source.
			if err := confirm(a.code(0)); err == nil {
				t.Error("the right code was taken from a source locked out by wrong ones")
			}
			// Another source, once the lockout has ended and the secret is fresh, is not held.
			a.Clock.Advance(2 * time.Hour)
			if err := confirm(a.code(0)); err == nil {
				t.Error("an enrolment that waited two hours was taken")
			}
			if a.Engine.TOTPEnrolled("alice") {
				t.Error("the expired enrolment was turned on")
			}
			start()
			a.Clock.Advance(5 * time.Minute)
			if err := confirm(a.code(0)); err != nil {
				t.Errorf("control: the right code five minutes in: %v", err)
			}
			if !a.Engine.TOTPEnrolled("alice") {
				t.Error("control: the enrolment was not turned on")
			}
		})
	}
}

// A waiting enrolment expires by itself, with no wrong code counted: a check found the
// break check "a waiting enrolment never expires" surviving, because the older test reached the refusal
// through the wrong-code lockout and not through the age (A-4181). The right code, two hours after
// enrol-totp, is refused as expired and nothing is turned on; the control is the right code nine minutes in.
func TestP8ConfirmTOTPRefusesAnEnrolmentThatWaitedTooLong(t *testing.T) {
	for _, src := range []string{"192.0.2.9", "2001:db8:1::9"} {
		t.Run(src, func(t *testing.T) {
			a := newTOTPBox(t)
			sess := a.login(src, "publickey")
			start := func() {
				out, err := a.action(sess, "enrol-totp", nil)
				if err != nil {
					t.Fatal(err)
				}
				sec, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
				a.secret = sec
			}
			start()
			a.Clock.Advance(2 * time.Hour)
			_, err := a.action(sess, "confirm-totp", map[string]any{"code": a.code(0)})
			if err == nil || !strings.Contains(err.Error(), "waited too long") {
				t.Errorf("the right code after two hours: %v", err)
			}
			if a.Engine.TOTPEnrolled("alice") {
				t.Error("the expired enrolment was turned on")
			}
			start()
			a.Clock.Advance(9 * time.Minute)
			if _, err := a.action(sess, "confirm-totp", map[string]any{"code": a.code(0)}); err != nil {
				t.Errorf("control: the right code nine minutes in: %v", err)
			}
			if !a.Engine.TOTPEnrolled("alice") {
				t.Error("control: the enrolment was not turned on")
			}
		})
	}
}

// Making a user's recovery codes (ten argon2id hashes) does not hold the lock a new session reads
// the enrolments under. While new-recovery-codes runs, the longest TOTPEnrolled waits is a small fraction of
// the action; the control is that the action does make ten hashes and the new codes work.
func TestP5NewRecoveryCodesDoNotHoldTheTOTPLock(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	sess := a.login("192.0.2.9", "publickey")
	t0 := time.Now()
	if _, err := a.action(sess, "new-recovery-codes", nil); err != nil {
		t.Fatal(err)
	}
	alone := time.Since(t0)
	stop := make(chan struct{})
	done := make(chan time.Duration)
	go func() {
		var worst time.Duration
		for {
			select {
			case <-stop:
				done <- worst
				return
			default:
			}
			t := time.Now()
			a.Engine.TOTPEnrolled("alice")
			if d := time.Since(t); d > worst {
				worst = d
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(10 * time.Millisecond)
	out, err := a.action(sess, "new-recovery-codes", nil)
	close(stop)
	if err != nil {
		t.Fatal(err)
	}
	if worst := <-done; worst > alone/4 {
		t.Errorf("TOTPEnrolled waited %v while new-recovery-codes, which takes %v alone, ran", worst, alone)
	}
	if codes, _ := out["recovery-codes"].([]string); len(codes) != 10 {
		t.Errorf("control: %d recovery codes", len(codes))
	}
}

// Alarms, the status's alarms and the history list's messages are held to what the actor may read.
// Deny: an actor with path rules for /ip/route only gets no alarm text and no commit message. Control: one
// allowed /system/health reads the alarm, one allowed "/" reads the messages, and root reads both.
func TestP5AlarmsAndHistoryFollowPathRules(t *testing.T) {
	x := newCredBox(t)
	x.Engine.RaiseAlarm("test-alarm", "the detail of an alarm that names bob")
	if err := x.run(x.root, "bob", "set-password", F{"password": "Correct-Horse-9-Battery"}); err != nil {
		t.Fatal(err)
	}
	narrow := operator("narrow", "/ip/route")
	health := operator("health", "/system/health")
	whole := operator("whole", "/")
	has := func(a commit.Actor) bool {
		for _, al := range x.Engine.AlarmsFor(a) {
			if al.Kind == "test-alarm" {
				return true
			}
		}
		return false
	}
	statusHas := func(a commit.Actor) bool {
		for _, al := range x.Engine.StatusFor(a).Alarms {
			if al.Kind == "test-alarm" {
				return true
			}
		}
		return false
	}
	if has(narrow) || statusHas(narrow) {
		t.Errorf("an actor refused /system/health read the alarm")
	}
	for name, a := range map[string]commit.Actor{"root": x.root, "an actor allowed /system/health": health} {
		if !has(a) || !statusHas(a) {
			t.Errorf("control: %s did not read the alarm", name)
		}
	}
	messages := func(a commit.Actor) int {
		list, err := x.Engine.HistoryFor(a, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, h := range list {
			if h.Message != "" {
				n++
			}
		}
		return n
	}
	if n := messages(narrow); n != 0 {
		t.Errorf("an actor with /ip/route only read %d commit messages", n)
	}
	for name, a := range map[string]commit.Actor{"root": x.root, "an actor allowed /": whole} {
		if messages(a) == 0 {
			t.Errorf("control: %s read no commit message", name)
		}
	}
}

// 48 requests at once of one session, each with a wrong current password, make at most the places'
// worth of hashes, so the process stays far under the 3 GiB that 48 hashes of 64 MiB take. Control: each
// request got an answer (a refusal, E-USER-8 or E-RATE), none an unexpected error, and one is a real check.
func TestP5ManyWrongCurrentPasswordsStayBounded(t *testing.T) {
	x := newCredBox(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[string]int{}
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := x.run(x.ann, "ann", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": "wrong-" + fmt.Sprint(i)})
			mu.Lock()
			codes[problemCodeOf(err)]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("48 requests: %v; process memory from the system %d MiB", codes, ms.Sys>>20)
	if codes["E-USER-8"] < 1 || codes["E-USER-8"]+codes["E-RATE"] != 48 {
		t.Errorf("answers %v", codes)
	}
	if ms.Sys > 1<<30 {
		t.Errorf("48 wrong current passwords took %d MiB", ms.Sys>>20)
	}
}

// A-2921: a web session may change its own user's SSH keys when it gives the current password with the commit.
// Deny: no password, a wrong one, and a wrong one counted toward the lockout so that the right one is then
// refused too. Control: the right one stores the key (IPv4 and IPv6 sources), another channel needs none, and
// the commit's audit entry records the change and never the password.
func TestOwnSSHKeysNeedTheCurrentPasswordFromTheWeb(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			web := x.ann
			web.Via, web.Source = "web", src
			with := func(pw string) string {
				c := x.Candidate(web)
				defer x.Engine.Discard(web, c)
				if _, _, err := x.Engine.Add(web, c, system.SSHKeyPath, F{"user": "ann", "key": sshKeyA}, commit.Placement{}); err != nil {
					t.Fatal(err)
				}
				var codes []string
				for _, p := range x.Commit(web, c, func(r *commit.Request) { r.CurrentPassword = pw }).Problems {
					if p.Severity == schema.SevError {
						codes = append(codes, p.Code)
					}
				}
				return strings.Join(codes, " ")
			}
			keys := func() int { _, cfg := x.Engine.Running(); return len(cfg.Rows(system.SSHKeyPath)) }
			if got := with(""); !strings.Contains(got, "E-USER-8") || keys() != 0 {
				t.Errorf("no current password: %q, keys %d", got, keys())
			}
			if got := with("Wrong-Password-1-Nope"); !strings.Contains(got, "E-USER-8") || keys() != 0 {
				t.Errorf("a wrong current password: %q, keys %d", got, keys())
			}
			before := len(x.Audit())
			if got := with(x.pw["ann"]); got != "" || keys() != 1 {
				t.Fatalf("control: the right current password: %q, keys %d", got, keys())
			}
			var found bool
			for _, en := range x.Audit()[before:] {
				if en.Event == "user.own-ssh-keys" && en.Result == "success" && en.User == "ann" {
					found = true
				}
				if b, _ := json.Marshal(en); strings.Contains(string(b), x.pw["ann"]) {
					t.Errorf("the audit holds the password: %s", b)
				}
			}
			if !found {
				t.Errorf("no audit entry of the change: %v", x.Audit()[before:])
			}
			// Another channel gives none.
			ssh := x.ann
			ssh.Via = "ssh"
			if got := x.code(ssh, x.add(ssh, system.SSHKeyPath, F{"user": "ann", "key": sshKeyB})); got != "" {
				t.Errorf("control: own key from an SSH session: %q", got)
			}
		})
	}
}

// A-2921: wrong current passwords on a commit count toward the lockout, as at a login, so the right one is
// then refused (the deny), while a source never locked out is accepted (the control).
func TestOwnSSHKeysWrongPasswordsLockOut(t *testing.T) {
	x := newCredBox(t)
	web := x.ann
	web.Via, web.Source = "web", "192.0.2.20"
	try := func(pw string) string {
		c := x.Candidate(web)
		defer x.Engine.Discard(web, c)
		if _, _, err := x.Engine.Add(web, c, system.SSHKeyPath, F{"user": "ann", "key": sshKeyC}, commit.Placement{}); err != nil {
			t.Fatal(err)
		}
		for _, p := range x.Commit(web, c, func(r *commit.Request) { r.CurrentPassword = pw }).Problems {
			if p.Severity == schema.SevError {
				return p.Code + " " + p.Message
			}
		}
		return ""
	}
	for i := 0; i < 40; i++ {
		try("Wrong-Password-1-Nope")
	}
	if got := try(x.pw["ann"]); !strings.Contains(got, "E-USER-8") {
		t.Fatalf("the right password after 40 wrong ones from one source: %q, want E-USER-8", got)
	}
	// Control: the same two steps with a few wrong ones, short of the lockout, then the right one.
	x = newCredBox(t)
	web = x.ann
	web.Via, web.Source = "web", "198.51.100.20"
	for i := 0; i < 2; i++ {
		try("Wrong-Password-1-Nope")
	}
	if got := try(x.pw["ann"]); got != "" {
		t.Errorf("control: the right password after two wrong ones: %q", got)
	}
}
