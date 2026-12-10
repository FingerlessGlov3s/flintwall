package commit_test

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// codeConfirmed is code with a confirm timer, which a commit that renames the actor's own user needs.
func (x *credBox) codeConfirmed(a commit.Actor, edit func(c string) error) string {
	x.T.Helper()
	c := x.Candidate(a)
	defer x.Engine.Discard(a, c)
	if err := edit(c); err != nil {
		return "error: " + err.Error()
	}
	var codes []string
	for _, p := range x.Commit(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute }).Problems {
		if p.Severity == schema.SevError {
			codes = append(codes, p.Code+" "+p.Message)
		}
	}
	if len(codes) == 0 && x.Engine.ConfirmStatusNow() != nil {
		if err := x.Engine.Confirm(context.Background(), a); err != nil {
			x.T.Fatal(err)
		}
	}
	return strings.Join(codes, " ")
}

// A token with user-admin renames its own user's row and, in the same commit, changes how that user
// logs in. The check for a token knew its own user by name only, and a renamed row has a new name. Deny, for a
// token of ann (admins) and of fay (full): the rename with a password, with an SSH key and with a wider token
// row, each E-USER-7 and nothing stored. Controls: the same changes to bob's row by the same token are taken,
// and the person's own rename alone is taken. Both families.
func TestP7TokenCantRenameItsOwnUserAndChangeItsLogin(t *testing.T) {
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		for _, who := range []string{"ann", "fay"} {
			for _, what := range []string{"password", "key", "token"} {
				t.Run(who+"/"+src+"/"+what, func(t *testing.T) {
					x := newCredBox(t)
					tok := x.p5Token("adm", who, src, strs("/system/user:read,write", "/test/link:read,write"), "commit", "user-admin")
					// edit renames target to name, and then changes how it logs in the way asked.
					keyFor := func(target string) string {
						if target == "bob" {
							return sshKeyB
						}
						return sshKeyA
					}
					edit := func(target, name string, scope []any, perms ...string) func(c string) error {
						return func(c string) error {
							f := F{"name": name}
							if what == "password" {
								f["password"] = "Correct-Horse-9-Battery"
							}
							switch what {
							case "key":
								if _, _, err := x.Engine.Add(tok, c, system.SSHKeyPath, F{"user": target, "key": keyFor(target)}, commit.Placement{}); err != nil {
									return err
								}
							case "token":
								if _, _, err := x.Engine.Add(tok, c, system.TokenPath, F{"name": "wider", "user": target, "scope": scope,
									"permissions": strs(perms...), "expires": "unlimited", "allowed-from": strs("192.0.2.0/24")}, commit.Placement{}); err != nil {
									return err
								}
							}
							_, _, err := x.Engine.Set(tok, c, system.UserPath, target, f, false)
							return err
						}
					}
					if got := x.codeConfirmed(tok, edit(who, who+"2", strs("/system/user:read,write"), "commit", "user-admin")); !strings.Contains(got, "E-USER-7") {
						t.Errorf("rename with %s by the token of %s: %q, want E-USER-7", what, who, got)
					}
					_, cfg := x.Engine.Running()
					for _, u := range cfg.Rows(system.UserPath) {
						if u.Get("name").Str() == who+"2" {
							t.Errorf("a refused rename was stored")
						}
					}
					if len(cfg.Rows(system.SSHKeyPath)) != 0 {
						t.Errorf("a refused key was stored")
					}
					// Control: the same change to bob's row, whose group the token's scope and group both hold.
					if got := x.codeConfirmed(tok, edit("bob", "bob2", strs("/test/link:read"), "commit")); got != "" {
						t.Errorf("control: bob renamed with %s by the token: %q", what, got)
					}
					// Control: the person renames her own row alone, and the positive of the same source.
					if who == "ann" {
						if got := x.codeConfirmed(x.ann, x.set(x.ann, system.UserPath, "ann", F{"name": "anne"})); got != "" {
							t.Errorf("control: ann's own rename: %q", got)
						}
					}
				})
			}
		}
	}
}

// (the owner's answer: all of them): from a web session, any commit that adds a way to log in as a user
// who reaches a shell asks for the current password. Deny, as fay (in full) from a web session with none given
// and with a wrong one, each E-USER-8 and nothing stored: a root key with root-login=key, a new user in full, a
// key for another administrator, principals on her own row. Controls: the same with her right password; the
// same from an SSH session with none; and a key for bob (no shell) from the web with none. Both families.
func TestP7WebSessionAddingAShellLoginAsksForThePassword(t *testing.T) {
	type edit func(x *credBox, a commit.Actor, c string) error
	cases := map[string]edit{
		"root key": func(x *credBox, a commit.Actor, c string) error {
			_, _, err := x.Engine.Add(a, c, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": strs("203.0.113.0/24", "2001:db8:9::/48")}, commit.Placement{})
			return err
		},
		"root-login": func(x *credBox, a commit.Actor, c string) error {
			_, _, err := x.Engine.Set(a, c, system.SSHServicePath, schema.SingletonID, F{"root-login": "key"}, false)
			return err
		},
		"new user in full": func(x *credBox, a commit.Actor, c string) error {
			_, _, err := x.Engine.Add(a, c, system.UserPath, F{"name": "eve", "group": "full", "password": "Correct-Horse-9-Battery",
				"allowed-address": strs("192.0.2.0/24")}, commit.Placement{})
			return err
		},
		"key for another administrator": func(x *credBox, a commit.Actor, c string) error {
			_, _, err := x.Engine.Add(a, c, system.SSHKeyPath, F{"user": "gus", "key": sshKeyB}, commit.Placement{})
			return err
		},
		"principals on her own row": func(x *credBox, a commit.Actor, c string) error {
			_, _, err := x.Engine.Set(a, c, system.UserPath, "fay", F{"principals": strs("fay-cert")}, false)
			return err
		},
	}
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		for name, mk := range cases {
			t.Run(src+"/"+name, func(t *testing.T) {
				x := newCredBox(t)
				addUser(t, x.Box, x.root, "gus", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
				web := x.fay
				web.Via, web.Source = "web", src
				try := func(a commit.Actor, pw string, edit edit) string {
					c := x.Candidate(a)
					defer x.Engine.Discard(a, c)
					if err := edit(x, a, c); err != nil {
						t.Fatal(err)
					}
					var codes []string
					for _, p := range x.Commit(a, c, func(r *commit.Request) { r.CurrentPassword, r.Confirm = pw, 5*time.Minute }).Problems {
						if p.Severity == schema.SevError {
							codes = append(codes, p.Code)
						}
					}
					if len(codes) == 0 && x.Engine.ConfirmStatusNow() != nil {
						if err := x.Engine.Confirm(context.Background(), a); err != nil {
							t.Fatal(err)
						}
					}
					return strings.Join(codes, " ")
				}
				_, before := x.Engine.Running()
				for _, pw := range []string{"", "Wrong-Password-1-Nope"} {
					if got := try(web, pw, mk); !strings.Contains(got, "E-USER-8") {
						t.Errorf("web, password %q: %q, want E-USER-8", pw, got)
					}
				}
				if _, now := x.Engine.Running(); len(now.Rows(system.UserPath)) != len(before.Rows(system.UserPath)) ||
					len(now.Rows(system.SSHKeyPath)) != 0 || len(now.Rows(system.RootKeyPath)) != 0 {
					t.Errorf("a refused change was stored")
				}
				// Controls.
				ssh := x.fay
				ssh.Via, ssh.Source = "ssh", src
				if got := try(ssh, "", mk); got != "" {
					t.Errorf("control: from an SSH session with none: %q", got)
				}
			})
			t.Run(src+"/"+name+"/right password", func(t *testing.T) {
				x := newCredBox(t)
				addUser(t, x.Box, x.root, "gus", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
				web := x.fay
				web.Via, web.Source = "web", src
				c := x.Candidate(web)
				defer x.Engine.Discard(web, c)
				if err := mk(x, web, c); err != nil {
					t.Fatal(err)
				}
				for _, p := range x.Commit(web, c, func(r *commit.Request) { r.CurrentPassword, r.Confirm = x.pw["fay"], 5*time.Minute }).Problems {
					if p.Severity == schema.SevError {
						t.Errorf("control: the right current password: %s %s", p.Code, p.Message)
					}
				}
			})
		}
		t.Run(src+"/a key for a user with no shell", func(t *testing.T) {
			x := newCredBox(t)
			web := x.fay
			web.Via, web.Source = "web", src
			if got := x.code(web, x.add(web, system.SSHKeyPath, F{"user": "bob", "key": sshKeyB})); got != "" {
				t.Errorf("control: bob's key from the web with no password: %q", got)
			}
		})
	}
}

// A rollback past an expire-password leaves the flag where it is now, with the password it belongs
// to, so the expired password does not work again. Control: a field that is not a credential (bob's
// allowed-address, changed in the same later commit) goes back, which says the rollback happened.
func TestP7RollbackKeepsMustChangePassword(t *testing.T) {
	x := newCredBox(t)
	rev0, _ := x.Engine.Running()
	if err := x.run(x.root, "bob", "expire-password", nil); err != nil {
		t.Fatal(err)
	}
	if got := x.code(x.root, x.set(x.root, system.UserPath, "bob", F{"allowed-address": strs("198.51.100.0/24")})); got != "" {
		t.Fatal(got)
	}
	bob := func() schema.Row {
		_, cfg := x.Engine.Running()
		for _, u := range cfg.Rows(system.UserPath) {
			if u.Get("name").Str() == "bob" {
				return u
			}
		}
		t.Fatal("no bob")
		return schema.Row{}
	}
	if !bob().Get("must-change-password").Bool() {
		t.Fatal("expire-password did not set the flag")
	}
	dry, err := x.Engine.Rollback(context.Background(), x.root, rev0, "", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var acks []string
	for _, p := range dry.Problems {
		if p.Severity == schema.SevWarning {
			acks = append(acks, p.Code)
		}
	}
	rep, err := x.Engine.Rollback(context.Background(), x.root, rev0, "", acks, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the rollback: %v %v", err, rep)
	}
	if !bob().Get("must-change-password").Bool() {
		t.Errorf("the rollback put must-change-password back to no")
	}
	if len(bob().Get("allowed-address").Items()) != 2 {
		t.Errorf("control: bob's allowed-address was not rolled back: %v", bob().Get("allowed-address"))
	}
}

// A-3159: a rollback keeps a user's principals and totp-required as they are now, and says so in the kept
// notice, so it never changes how an existing user logs in. Bob's principals and totp-required are set after
// rev0; the rollback leaves both. Control: bob's allowed-address, changed in the same commit, goes back (so the
// rollback happened), and the notice names both fields.
func TestRollbackKeepsPrincipalsAndTOTPRequired(t *testing.T) {
	x := newCredBox(t)
	rev0, _ := x.Engine.Running()
	if got := x.code(x.root, x.set(x.root, system.UserPath, "bob", F{
		"principals": strs("ops-bob"), "totp-required": true, "allowed-address": strs("198.51.100.0/24", "2001:db8::/32")})); got != "" {
		t.Fatal(got)
	}
	bob := func() schema.Row {
		_, cfg := x.Engine.Running()
		for _, u := range cfg.Rows(system.UserPath) {
			if u.Get("name").Str() == "bob" {
				return u
			}
		}
		t.Fatal("no bob")
		return schema.Row{}
	}
	before := bob()
	if len(before.Get("principals").Items()) != 1 || !before.Get("totp-required").Bool() {
		t.Fatalf("setup: %v %v", before.Get("principals"), before.Get("totp-required"))
	}
	dry, err := x.Engine.Rollback(context.Background(), x.root, rev0, "", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var acks []string
	for _, p := range dry.Problems {
		if p.Severity == schema.SevWarning {
			acks = append(acks, p.Code)
		}
	}
	rep, err := x.Engine.Rollback(context.Background(), x.root, rev0, "", acks, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("the rollback: %v %v", err, rep)
	}
	now := bob()
	if len(now.Get("principals").Items()) != 1 || !now.Get("totp-required").Bool() {
		t.Errorf("the rollback changed how bob logs in: principals %v, totp-required %v", now.Get("principals"), now.Get("totp-required"))
	}
	if now.Get("allowed-address") == before.Get("allowed-address") {
		t.Errorf("control: bob's allowed-address was not rolled back")
	}
	var notice string
	for _, p := range rep.Problems {
		if p.Code == "N-USER-1" {
			notice = p.Message
		}
	}
	if !strings.Contains(notice, "principals") || !strings.Contains(notice, "totp-required") || !strings.Contains(notice, "bob") {
		t.Errorf("the kept notice does not name them: %q", notice)
	}
}

// A web session ends when a commit takes its source out of its user's allowed-address, and when it
// makes the user's second factor compulsory for a session that was never asked for a code. Deny: alice's
// sessions from 192.0.2.10 and from 2001:db8::5, each with its own commit that narrows allowed-address to the
// other family. Controls: the session whose source is still inside stays; rita's session stays through both;
// alice's session stays through a commit that leaves allowed-address as it is.
func TestP7WebSessionEndsWithItsUsersAddressAndSecondFactor(t *testing.T) {
	alive := func(w *webBox, tok string) bool { _, ok := w.Engine.WebSessionByToken(tok); return ok }
	// carol is in a group with the web channel, so she is the other user whose sessions must stay.
	carolBox := func(t *testing.T) *webBox {
		w := newWebBox(t)
		addGroup(t, w.Box, F{"name": "webops", "path-rules": strs("/test:read,write"), "permissions": strs("commit"), "login-channels": strs("web", "ssh")})
		addUser(t, w.Box, w.root, "carol", "webops", w.pw, "192.0.2.0/24", "2001:db8::/32")
		return w
	}
	narrow := func(w *webBox, user string, keep ...string) {
		c := w.Candidate(w.root)
		if !w.Set(w.root, c, system.UserPath, user, F{"allowed-address": strs(keep...)}) {
			w.T.Fatal("set")
		}
		w.MustApply(w.root, c)
	}
	for _, tc := range []struct{ out, keep string }{{"192.0.2.10", "2001:db8::/32"}, {"2001:db8::5", "192.0.2.0/24"}} {
		t.Run(tc.out, func(t *testing.T) {
			w := carolBox(t)
			other := "2001:db8::5"
			if tc.out == other {
				other = "192.0.2.10"
			}
			gone, err := w.login("alice", w.pw, tc.out)
			if err != nil {
				t.Fatal(err)
			}
			stays, err := w.login("alice", w.pw, other)
			if err != nil {
				t.Fatal(err)
			}
			rita, err := w.login("carol", w.pw, tc.out)
			if err != nil {
				t.Fatal(err)
			}
			w.setWeb(system.WebServicePath, F{"max-sessions": 30})
			if !alive(w, gone.Token) || !alive(w, stays.Token) || !alive(w, rita.Token) {
				t.Fatal("control: a commit that leaves allowed-address ended a session")
			}
			narrow(w, "alice", tc.keep)
			if alive(w, gone.Token) {
				t.Errorf("the session from %s survived its source leaving allowed-address", tc.out)
			}
			if !alive(w, stays.Token) || !alive(w, rita.Token) {
				t.Errorf("control: a session whose source is inside, or another user's, was ended")
			}
		})
	}
	t.Run("totp-required", func(t *testing.T) {
		w := carolBox(t)
		a, err := w.login("alice", w.pw, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		rita, _ := w.login("carol", w.pw, "2001:db8::6")
		c := w.Candidate(w.root)
		if !w.Set(w.root, c, system.UserPath, "alice", F{"totp-required": true}) {
			t.Fatal("set")
		}
		w.MustApply(w.root, c)
		if alive(w, a.Token) {
			t.Errorf("the session that gave no code survived totp-required")
		}
		if !alive(w, rita.Token) {
			t.Errorf("control: another user's session was ended")
		}
	})
	// The rule ends a session that never gave a code, not every session of the user. alice is
	// enrolled; one web session of hers gives its code and one does not. totp-required ends the second and
	// keeps the first, on both families.
	t.Run("totp-required keeps a session that gave its code", func(t *testing.T) {
		w := carolBox(t)
		ssh := w.Engine.ActorForSession("alice")
		ss, err := w.Engine.NewSessionWith(ssh, commit.SessionOptions{Via: "ssh", Source: "192.0.2.10", Local: "192.0.2.1:22", Auth: "publickey", Declared: true, Interactive: true})
		if err != nil {
			t.Fatal(err)
		}
		ssh.Via, ssh.Session, ssh.Source = "ssh", ss.ID, "192.0.2.10"
		out, err := w.Engine.RunAction(context.Background(), ssh, system.UserPath, "alice", "enrol-totp", map[string]any{"current-password": w.pw})
		if err != nil {
			t.Fatal(err)
		}
		sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Engine.RunAction(context.Background(), ssh, system.UserPath, "alice", "confirm-totp", map[string]any{"code": refTOTP(sec, w.Clock.Now().Unix(), 6)}); err != nil {
			t.Fatal(err)
		}
		w.Clock.Advance(31 * time.Second)
		gave, err := w.login("alice", w.pw, "2001:db8::7")
		if err != nil {
			t.Fatal(err)
		}
		v, _ := w.Engine.WebSessionByToken(gave.Token)
		web := w.Engine.ActorForSession("alice")
		web.Via, web.Session, web.Source = "web", v.ID, "2001:db8::7"
		if err := w.Engine.VerifySecondFactor(web, refTOTP(sec, w.Clock.Now().Unix(), 6)); err != nil {
			t.Fatalf("the code: %v", err)
		}
		owes, err := w.login("alice", w.pw, "192.0.2.11")
		if err != nil {
			t.Fatal(err)
		}
		c := w.Candidate(w.root)
		if !w.Set(w.root, c, system.UserPath, "alice", F{"totp-required": true}) {
			t.Fatal("set")
		}
		w.MustApply(w.root, c)
		if !alive(w, gave.Token) {
			t.Errorf("the session that gave its code was ended by totp-required")
		}
		if alive(w, owes.Token) && w.Engine.SecondFactor(mustSession(t, w, owes.Token)) == "" {
			t.Errorf("a session that gave no code goes on with no second factor")
		}
	})
}

func mustSession(t *testing.T, w *webBox, tok string) string {
	t.Helper()
	v, ok := w.Engine.WebSessionByToken(tok)
	if !ok {
		t.Fatal("no session")
	}
	return v.ID
}

// (the owner's answer, A-3159): a rollback matches a user by name as well as row id, so a user made
// again under the same name keeps the credentials it has now, and root's keys and root-login stay as they are
// now. Setup: dan has a key and root has a key with root-login=key at the target; since then dan was removed and
// made again with another password and key, root's key was removed and root-login turned off, and eve (who is
// not made again) was removed. The rollback, from a web session of fay, keeps dan's password and key (and his
// row), root's empty key list and root-login=no, says so in notices, and brings eve back (the control that the
// rollback happened) along with a field of bob's. Both families.
func TestP7RollbackKeepsAReMadeUserAndRootsKeys(t *testing.T) {
	for _, src := range []string{"192.0.2.40", "2001:db8::40"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			good := "Correct-Horse-9-Battery"
			danID := addUser(t, x.Box, x.root, "dan", "peers", newPassword(t), "192.0.2.0/24")
			addUser(t, x.Box, x.root, "eve", "peers", newPassword(t), "192.0.2.0/24")
			if got := x.code(x.root, x.add(x.root, system.SSHKeyPath, F{"user": "dan", "key": sshKeyA})); got != "" {
				t.Fatal(got)
			}
			if got := x.code(x.root, x.add(x.root, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": strs("203.0.113.0/24", "2001:db8:9::/48")})); got != "" {
				t.Fatal(got)
			}
			if got := x.codeConfirmed(x.root, func(c string) error {
				_, _, err := x.Engine.Set(x.root, c, system.SSHServicePath, schema.SingletonID, F{"root-login": "key"}, false)
				return err
			}); got != "" {
				t.Fatal(got)
			}
			rev0, _ := x.Engine.Running()

			c := x.Candidate(x.root)
			if _, err := x.Engine.Remove(x.root, c, system.SSHKeyPath, sshKeyA); err != nil {
				t.Fatal(err)
			}
			if _, err := x.Engine.Remove(x.root, c, system.UserPath, "dan"); err != nil {
				t.Fatal(err)
			}
			if _, err := x.Engine.Remove(x.root, c, system.UserPath, "eve"); err != nil {
				t.Fatal(err)
			}
			if _, err := x.Engine.Remove(x.root, c, system.RootKeyPath, system.SampleKey); err != nil {
				t.Fatal(err)
			}
			if _, _, err := x.Engine.Set(x.root, c, system.UserPath, "bob", F{"allowed-address": strs("198.51.100.0/24")}, false); err != nil {
				t.Fatal(err)
			}
			if _, _, err := x.Engine.Set(x.root, c, system.SSHServicePath, schema.SingletonID, F{"root-login": "no"}, false); err != nil {
				t.Fatal(err)
			}
			var acks0 []string
			for _, p := range x.Commit(x.root, c, func(r *commit.Request) { r.DryRun = true; r.Confirm = 5 * time.Minute }).Problems {
				if p.Severity == schema.SevWarning {
					acks0 = append(acks0, p.Code)
				}
			}
			x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = acks0; r.Confirm = 5 * time.Minute })
			if err := x.Engine.Confirm(context.Background(), x.root); err != nil {
				t.Fatal(err)
			}
			addUser(t, x.Box, x.root, "dan", "peers", good, "192.0.2.0/24")
			if got := x.code(x.root, x.add(x.root, system.SSHKeyPath, F{"user": "dan", "key": sshKeyB})); got != "" {
				t.Fatal(got)
			}
			byName := func(c *schema.Config, name string) (schema.Row, bool) {
				for _, u := range c.Rows(system.UserPath) {
					if u.Get("name").Str() == name {
						return u, true
					}
				}
				return schema.Row{}, false
			}
			_, now := x.Engine.Running()
			danNow, _ := byName(now, "dan")
			if danNow.ID == danID {
				t.Fatal("setup: dan was not made again under another row id")
			}

			web := x.fay
			web.Via, web.Source = "web", src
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
			rep, err := x.Engine.Rollback(context.Background(), web, rev0, "", acks, false)
			if err != nil || rep.Status != commit.StatusApplied {
				t.Fatalf("the rollback: %v %v", err, rep)
			}
			_, after := x.Engine.Running()
			danAfter, found := byName(after, "dan")
			if !found || danAfter.Get("password") != danNow.Get("password") || danAfter.ID != danNow.ID {
				t.Errorf("dan after the rollback: found %v, password kept %v, row kept %v", found, danAfter.Get("password") == danNow.Get("password"), danAfter.ID == danNow.ID)
			}
			var danKeys []string
			for _, k := range after.Rows(system.SSHKeyPath) {
				if k.Get("user").Str() == danNow.ID {
					danKeys = append(danKeys, k.Get("key").Str())
				}
			}
			if len(danKeys) != 1 || danKeys[0] != sshKeyB {
				t.Errorf("dan's keys after the rollback: %v, want only the one he has now", danKeys)
			}
			if n := len(after.Rows(system.RootKeyPath)); n != 0 {
				t.Errorf("a root key that was removed came back: %d", n)
			}
			if r, _ := after.Row(system.SSHServicePath, schema.SingletonID); r.Get("root-login").Str() != "no" {
				t.Errorf("root-login after the rollback: %q, want no", r.Get("root-login").Str())
			}
			var said bool
			for _, p := range rep.Problems {
				if p.Code == "N-USER-1" && strings.Contains(p.Message, "of dan") && strings.Contains(p.Message, "root") {
					said = true
				}
			}
			if !said {
				t.Errorf("the report does not say what was kept: %v", rep.Problems)
			}
			// Controls: the rollback did happen.
			if _, found := byName(after, "eve"); !found {
				t.Errorf("control: eve, who is not made again, did not come back")
			}
			if bob, _ := byName(after, "bob"); len(bob.Get("allowed-address").Items()) != 2 {
				t.Errorf("control: bob's allowed-address was not rolled back: %v", bob.Get("allowed-address"))
			}
		})
	}
}
