package commit_test

import (
	"context"
	"encoding/base32"
	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/store"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// errCodes is the codes of the errors in a report, space separated.
func errCodes(rep *commit.Report) string {
	var codes []string
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			codes = append(codes, p.Code)
		}
	}
	return strings.Join(codes, " ")
}

// The own-credential rules find the actor's row in the OLD config. A commit that renames the row, or
// removes it and adds one of the same name, changes the actor's own password or keys from a web session with
// no current password; each is refused E-USER-8, for fay (in full, which the group comparison does not catch)
// and for ann (in admins). Controls: the rename alone is taken (with the confirm it needs), a rename with a
// key and the current password is taken, and the same changes from an SSH session are not held to the key rule.
// Both families.
func TestP6OwnCredentialRulesFollowTheRow(t *testing.T) {
	const newPw = "Correct-Horse-9-Battery"
	for _, src := range []string{"192.0.2.30", "2001:db8::30"} {
		for _, who := range []string{"fay", "ann"} {
			t.Run(who+"/"+src, func(t *testing.T) {
				x := newCredBox(t)
				actor := map[string]commit.Actor{"fay": x.fay, "ann": x.ann}[who]
				web := actor
				web.Via, web.Source = "web", src
				renamed := who + "2"
				try := func(a commit.Actor, edit func(c string) error, tune ...func(*commit.Request)) string {
					t.Helper()
					c := x.Candidate(a)
					defer x.Engine.Discard(a, c)
					if err := edit(c); err != nil {
						t.Fatal(err)
					}
					return errCodes(x.Commit(a, c, tune...))
				}
				confirm := func(r *commit.Request) { r.Confirm = 5 * time.Minute }
				userRows := func() int { _, cfg := x.Engine.Running(); return len(cfg.Rows(system.UserPath)) }
				nameOf := func() string {
					_, cfg := x.Engine.Running()
					for _, u := range cfg.Rows(system.UserPath) {
						if n := u.Get("name").Str(); n == who || n == renamed {
							return n
						}
					}
					return ""
				}
				idOf := func() string {
					_, cfg := x.Engine.Running()
					for _, u := range cfg.Rows(system.UserPath) {
						if u.Get("name").Str() == who {
							return u.ID
						}
					}
					return ""
				}
				keys := func() int { _, cfg := x.Engine.Running(); return len(cfg.Rows(system.SSHKeyPath)) }

				// Deny 1: rename and password.
				if got := try(web, x.set(web, system.UserPath, who, F{"name": renamed, "password": newPw}), confirm); !strings.Contains(got, "E-USER-8") {
					t.Errorf("rename and password: %q, want E-USER-8", got)
				}
				// Deny 2: rename and an SSH key (the key is staged first, while the row still has its name).
				renameAndKeyBy := func(a commit.Actor) func(string) error {
					return func(c string) error {
						if _, _, err := x.Engine.Add(a, c, system.SSHKeyPath, F{"user": idOf(), "key": sshKeyA}, commit.Placement{}); err != nil {
							return err
						}
						_, _, err := x.Engine.Set(a, c, system.UserPath, who, F{"name": renamed}, false)
						return err
					}
				}
				renameAndKey := renameAndKeyBy(web)
				if got := try(web, renameAndKey, confirm); !strings.Contains(got, "E-USER-8") {
					t.Errorf("rename and key: %q, want E-USER-8", got)
				}
				// Deny 3: remove the row, add one of the same name with a new password.
				reAdd := func(c string) error {
					if _, err := x.Engine.Remove(web, c, system.UserPath, who); err != nil {
						return err
					}
					_, _, err := x.Engine.Add(web, c, system.UserPath, F{"name": who, "group": map[string]string{"fay": "full", "ann": "admins"}[who],
						"password": newPw, "allowed-address": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
					return err
				}
				if got := try(web, reAdd, confirm); !strings.Contains(got, "E-USER-8") {
					t.Errorf("remove and add: %q, want E-USER-8", got)
				}
				if keys() != 0 || nameOf() != who || userRows() != 3 {
					t.Fatalf("a refused commit changed the box: %d keys, user %q, %d users", keys(), nameOf(), userRows())
				}

				// Controls, as dry runs (the same checks, and the box is left as it is). The rename alone changes
				// no credential, and a rename with a key is taken with the current password given.
				dry := func(r *commit.Request) { r.DryRun, r.Confirm = true, 5*time.Minute }
				if got := try(web, x.set(web, system.UserPath, who, F{"name": renamed}), dry); got != "" {
					t.Errorf("control: the rename alone: %q", got)
				}
				if got := try(web, renameAndKey, dry, func(r *commit.Request) { r.CurrentPassword = x.pw[who] }); got != "" {
					t.Errorf("control: rename and key with the current password: %q", got)
				}
				// The same rename and key from an SSH session is not held to the key rule, and a rename
				// and password is held in every channel.
				ssh := actor
				ssh.Via, ssh.Source = "ssh", src
				if got := try(ssh, renameAndKeyBy(ssh), dry); got != "" {
					t.Errorf("control: rename and key from SSH: %q", got)
				}
				if got := try(ssh, x.set(ssh, system.UserPath, who, F{"name": renamed, "password": newPw}), dry); !strings.Contains(got, "E-USER-8") {
					t.Errorf("rename and password from SSH: %q, want E-USER-8", got)
				}
			})
		}
	}
}

// A-3159: a rollback never changes an existing user's credentials. fay (in full) changes her own
// password with set-password and her keys from an SSH session, bob's password is set by root, a user (eve) is
// added and another (dan) removed, then fay rolls back to the revision before all of it, from a web session.
// It is taken (it was refused E-USER-8); fay's and bob's passwords and fay's key stay as they are; a field of
// bob's that is not a credential goes back (the control that the rollback happened); dan comes back with his old
// row; eve is removed; and the report says what was kept. Both families.
func TestP6RollbackKeepsExistingCredentials(t *testing.T) {
	for _, src := range []string{"192.0.2.40", "2001:db8::40"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			good := "Correct-Horse-9-Battery"
			addUser(t, x.Box, x.root, "dan", "peers", newPassword(t), "192.0.2.0/24")
			rev0, cfg0 := x.Engine.Running()
			byName := func(c *schema.Config, name string) (schema.Row, bool) {
				for _, u := range c.Rows(system.UserPath) {
					if u.Get("name").Str() == name {
						return u, true
					}
				}
				return schema.Row{}, false
			}
			danBefore, _ := byName(cfg0, "dan")

			ssh := x.fay
			ssh.Via, ssh.Source = "ssh", src
			if err := x.run(ssh, "fay", "set-password", F{"password": good, "current-password": x.pw["fay"]}); err != nil {
				t.Fatal(err)
			}
			if got := x.code(ssh, x.add(ssh, system.SSHKeyPath, F{"user": "fay", "key": sshKeyA})); got != "" {
				t.Fatal(got)
			}
			if err := x.run(x.root, "bob", "set-password", F{"password": good}); err != nil {
				t.Fatal(err)
			}
			if got := x.code(x.root, func(c string) error {
				if _, err := x.Engine.Remove(x.root, c, system.UserPath, "dan"); err != nil {
					return err
				}
				if _, _, err := x.Engine.Set(x.root, c, system.UserPath, "bob", F{"allowed-address": strs("198.51.100.0/24")}, false); err != nil {
					return err
				}
				_, _, err := x.Engine.Add(x.root, c, system.UserPath, F{"name": "eve", "group": "peers", "password": good, "allowed-address": strs("192.0.2.0/24")}, commit.Placement{})
				return err
			}); got != "" {
				t.Fatal(got)
			}
			_, now := x.Engine.Running()
			fayNow, _ := byName(now, "fay")
			bobNow, _ := byName(now, "bob")
			keysNow := len(now.Rows(system.SSHKeyPath))

			web := x.fay
			web.Via, web.Source = "web", src
			// The rollback asks to acknowledge what it warns of, W-USER-2 among it: dan and eve change.
			dry, err := x.Engine.Rollback(context.Background(), web, rev0, "", nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var acks []string
			for _, p := range dry.Problems {
				if p.Severity == schema.SevWarning {
					acks = append(acks, p.Code)
				}
			}
			if !slices.Contains(acks, "W-USER-2") {
				t.Errorf("a rollback that brings back dan and removes eve did not warn W-USER-2: %v", acks)
			}
			rep, err := x.Engine.Rollback(context.Background(), web, rev0, "", acks, false)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Status != commit.StatusApplied {
				t.Fatalf("the rollback: %s, %v", rep.Status, rep.Problems)
			}
			_, after := x.Engine.Running()
			fayAfter, _ := byName(after, "fay")
			bobAfter, _ := byName(after, "bob")
			if fayAfter.Get("password") != fayNow.Get("password") || fayNow.Get("password").IsZero() {
				t.Errorf("fay's password changed or was never set")
			}
			if bobAfter.Get("password") != bobNow.Get("password") {
				t.Errorf("bob's password was rolled back")
			}
			if len(after.Rows(system.SSHKeyPath)) != keysNow || keysNow != 1 {
				t.Errorf("fay's key: %d after, %d before the rollback", len(after.Rows(system.SSHKeyPath)), keysNow)
			}
			// Control: the rollback did happen, for what is not a credential.
			if bobAfter.Get("allowed-address") == bobNow.Get("allowed-address") {
				t.Errorf("control: bob's allowed-address was not rolled back")
			}
			if _, found := byName(after, "eve"); found {
				t.Errorf("eve, who the rollback removes, is still there")
			}
			dan, found := byName(after, "dan")
			if !found || dan.Get("password") != danBefore.Get("password") {
				t.Errorf("dan did not come back with his old row (found %v)", found)
			}
			var said bool
			for _, p := range rep.Problems {
				if p.Code == "N-USER-1" && strings.Contains(p.Message, "SSH keys and password of fay") && strings.Contains(p.Message, "password of bob") {
					said = true
				}
			}
			if !said {
				t.Errorf("the report does not say what was kept: %v", rep.Problems)
			}
		})
	}
}

// One revision's history entry carries the commit message only to an actor that may read the whole
// config, as the list does, and the alarm counts are zero for an actor refused /system/health. Controls: an
// actor allowed "/" reads the message, and one allowed /system/health reads the counts.
func TestP6HistoryEntryAndAlarmCountsFollowPathRules(t *testing.T) {
	x := newCredBox(t)
	x.Engine.RaiseAlarm("test-alarm", "the detail of an alarm that names bob")
	if err := x.run(x.root, "bob", "set-password", F{"password": "Correct-Horse-9-Battery"}); err != nil {
		t.Fatal(err)
	}
	rev, _ := x.Engine.Running()
	narrow, health, whole := operator("narrow", "/ip/route"), operator("health", "/system/health"), operator("whole", "/")
	msg := func(a commit.Actor) string {
		h, err := x.Engine.HistoryAtFor(a, rev)
		if err != nil {
			t.Fatal(err)
		}
		return h.Message
	}
	if got := msg(x.root); got == "" {
		t.Fatalf("control: root reads no message of revision %d", rev)
	}
	if got := msg(whole); got == "" {
		t.Errorf("control: an actor allowed / reads no message")
	}
	if got := msg(narrow); got != "" {
		t.Errorf("an actor with /ip/route only read %q", got)
	}
	if n := x.Engine.AlarmCountsFor(narrow); n.Warning+n.Error+n.Critical+n.Info != 0 || n.Highest != "none" {
		t.Errorf("an actor refused /system/health read counts %+v", n)
	}
	for name, a := range map[string]commit.Actor{"root": x.root, "an actor allowed /system/health": health} {
		if n := x.Engine.AlarmCountsFor(a); n.Warning+n.Error+n.Critical+n.Info == 0 {
			t.Errorf("control: %s read no counts", name)
		}
	}
}

// An audit entry of a password, code or token action carries the user's name after the object's path
// ("/system/user bob"), and the path rules are asked about the object. An actor allowed "/" and refused
// /system/user does not read it; one allowed only /system/user and the audit log does. Both read an entry about
// a path the rules allow (a control that the entries are read at all).
func TestP6AuditEntryOfAUserActionFollowsTheUserPathRule(t *testing.T) {
	x := newCredBox(t)
	if err := x.run(x.root, "bob", "set-password", F{"password": "Correct-Horse-9-Battery"}); err != nil {
		t.Fatal(err)
	}
	rules := func(name string, rs ...auth.Rule) commit.Actor {
		g := auth.Group{Name: name, Perms: map[string]bool{auth.PermCommit: true}, Rules: rs}
		return commit.Actor{User: name, Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}, Allow: func(path, verb string) bool { return g.Check(path, verb).Allowed }}
	}
	rd := []string{auth.Read}
	noUsers := rules("nousers", auth.Rule{Prefix: "/", Verbs: rd}, auth.Rule{Prefix: "/system/user", Verbs: []string{"!" + auth.Read}})
	onlyUsers := rules("onlyusers", auth.Rule{Prefix: "/system/user", Verbs: rd}, auth.Rule{Prefix: "/system/logging/audit", Verbs: rd})
	count := func(a commit.Actor) (users, others int) {
		list, err := x.Engine.AuditEntriesFiltered(a, store.AuditFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, en := range list {
			switch {
			case en.Event == "user.set-password":
				users++
			case en.Path != "" && !strings.HasPrefix(en.Path, "/system/user"):
				others++
			}
		}
		return
	}
	if u, _ := count(x.root); u == 0 {
		t.Fatal("control: root reads no set-password entry")
	}
	if u, _ := count(noUsers); u != 0 {
		t.Errorf("an actor refused /system/user read %d set-password entries", u)
	}
	if u, _ := count(onlyUsers); u == 0 {
		t.Errorf("control: an actor allowed /system/user read no set-password entry")
	}
}

// Confirm-totp makes the ten recovery-code hashes only for a code that matched. A wrong code, and a
// code from a source already locked out, make none (they used to make ten, holding one of the two places that
// every password check shares). Control: the right code makes ten and enrols. Both families.
func TestP6ConfirmTOTPHashesOnlyForARightCode(t *testing.T) {
	for _, src := range []string{"192.0.2.31", "2001:db8:1::31"} {
		t.Run(src, func(t *testing.T) {
			a := newTOTPBox(t)
			sess := a.login(src, "publickey")
			out, err := a.action(sess, "enrol-totp", nil)
			if err != nil {
				t.Fatal(err)
			}
			a.secret, _ = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
			confirm := func(code string) error {
				_, err := a.action(sess, "confirm-totp", map[string]any{"code": code})
				return err
			}
			hashes := func(code string) (int64, error) {
				before := login.HashesMade()
				err := confirm(code)
				return login.HashesMade() - before, err
			}
			if n, err := hashes("000000"); err == nil || n != 0 {
				t.Errorf("a wrong code: %d hashes, %v; want none and a refusal", n, err)
			}
			for i := 0; i < 5; i++ {
				confirm("000000")
			}
			// Locked out now: even the right code is refused, with no hash made for it.
			if n, err := hashes(a.code(0)); err == nil || n != 0 {
				t.Errorf("a locked-out source: %d hashes, %v; want none and a refusal", n, err)
			}
			// Control: another source, the right code, makes the ten hashes and enrols.
			sess = a.login("198.51.100.31", "publickey")
			if n, err := hashes(a.code(0)); err != nil || n != 10 {
				t.Errorf("control: the right code: %d hashes, %v; want 10 and no error", n, err)
			}
			if !a.Engine.TOTPEnrolled("alice") {
				t.Error("control: the enrolment was not turned on")
			}
		})
	}
}

// A source locked out of its current-password checks costs no hash for the next try (it cost one each
// time, as the hash came before the lockout was read). Deny: after the lockout, ten tries with the right
// password make no hash and are all refused. Control: a source not locked out makes one hash per try, and the
// right password is accepted. Both families.
func TestP6LockedOutSourceCostsNoHash(t *testing.T) {
	for _, src := range []string{"192.0.2.50", "2001:db8::50"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			web := x.ann
			sess, err := x.Engine.NewSessionWith(web, commit.SessionOptions{Via: "web", Source: src}) // the session's own source is what is counted
			if err != nil {
				t.Fatal(err)
			}
			web.Via, web.Source, web.Session = "web", src, sess.ID
			try := func(pw string) (int64, error) {
				before := login.VerifiesMade()
				err := x.run(web, "ann", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": pw})
				return login.VerifiesMade() - before, err
			}
			for i := 0; i < 40; i++ {
				try("Wrong-Password-1-Nope")
			}
			for i := 0; i < 10; i++ {
				if n, err := try(x.pw["ann"]); n != 0 || problemCodeOf(err) != "E-USER-8" {
					t.Fatalf("locked out, try %d: %d hashes, %v; want none and E-USER-8", i, n, err)
				}
			}
			// Control: a box whose source was never counted makes one hash for the right password and takes it.
			y := newCredBox(t)
			before := login.VerifiesMade()
			err = y.run(y.ann, "ann", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": y.pw["ann"]})
			if n := login.VerifiesMade() - before; err != nil || n < 1 {
				t.Errorf("control: %d hashes, %v; want at least 1 and no error", n, err)
			}
		})
	}
}
