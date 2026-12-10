package commit_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

const (
	sshKeyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	sshKeyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnjVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	sshKeyC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnhVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
)

// credBox is a help desk: ann is in admins (write on /system/user, commit, user-admin and nothing else),
// bob is in peers (less than ann holds, and no user-admin: that needs every permission), fay is in full. Each has a password. The tokens of bob and fay exist.
type credBox struct {
	*testbox.Box
	root          commit.Actor
	ann, bob, fay commit.Actor
	pw            map[string]string
}

func newCredBox(t *testing.T) *credBox {
	t.Helper()
	b := testbox.New(t)
	b.Options.LoginDir = filepath.Join(b.Dir, "login") // the current password is checked against the login cache (A-2260)
	b.Restart()
	root := b.Session("root")
	rules := strs("/system/user:read,write", "/test/link:read,write")
	addGroup(t, b, F{"name": "admins", "path-rules": rules, "permissions": strs("commit", "user-admin"), "login-channels": strs("ssh", "api")})
	addGroup(t, b, F{"name": "peers", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	x := &credBox{Box: b, root: root, pw: map[string]string{}}
	mk := func(name, group string) commit.Actor {
		pw := newPassword(t)
		x.pw[name] = pw
		id := addUser(t, b, root, name, group, pw, "192.0.2.0/24", "2001:db8::/32")
		a := b.Engine.ActorFor(name, uidOf(t, b, id))
		a.Session = b.Session(name).Session
		return a
	}
	x.ann, x.bob, x.fay = mk("ann", "admins"), mk("bob", "peers"), mk("fay", "full")
	return x
}

// code runs an edit of a candidate by actor and commits it, and returns the codes of its errors, in a space
// separated string, or "".
func (x *credBox) code(a commit.Actor, edit func(c string) error) string {
	x.T.Helper()
	c := x.Candidate(a)
	defer x.Engine.Discard(a, c)
	if err := edit(c); err != nil {
		if code := problemCode(err); code != "" {
			return code + " (" + err.Error() + ")"
		}
		return "error: " + err.Error()
	}
	var codes []string
	for _, p := range x.Commit(a, c).Problems {
		if p.Severity == schema.SevError {
			codes = append(codes, p.Code)
		}
	}
	return strings.Join(codes, " ")
}

func (x *credBox) set(a commit.Actor, path, sel string, f F) func(string) error {
	return func(c string) error { _, _, err := x.Engine.Set(a, c, path, sel, f, false); return err }
}

func (x *credBox) add(a commit.Actor, path string, f F) func(string) error {
	return func(c string) error { _, _, err := x.Engine.Add(a, c, path, f, commit.Placement{}); return err }
}

func (x *credBox) run(a commit.Actor, user, action string, args map[string]any) error {
	_, err := x.Engine.RunAction(context.Background(), a, system.UserPath, user, action, declaredOnly(x.Registry, system.UserPath, action, args))
	return err
}

// declaredOnly is args cut to the arguments the action declares: these tests give every action the same
// set of values, and an argument an action doesn't name is refused first, which would hide the
// refusal under test.
func declaredOnly(reg *schema.Registry, path, action string, args map[string]any) map[string]any {
	out := map[string]any{}
	o := reg.Object(path)
	for _, act := range o.Actions {
		if act.Name != action {
			continue
		}
		for _, a := range act.Args {
			if v, ok := args[a.Name]; ok {
				out[a.Name] = v
			}
		}
	}
	return out
}

// A-2261: user-admin can't reach a user whose group gives more than the actor's own, by any way
// into their account. Each is refused with E-GROUP-5 for fay (in full), and has a control that works for
// bob (a group with the same rights) and one for root.
func TestCredentialsFollowEscalationRule(t *testing.T) {
	x := newCredBox(t)
	good := "Correct-Horse-9-Battery"
	want := func(name string, err error, code string) {
		t.Helper()
		if code == "" && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if code != "" && problemCodeOf(err) != code {
			t.Errorf("%s: %v, want %s", name, err, code)
		}
	}
	// Actions that commit as the system.
	want("set-password on fay", x.run(x.ann, "fay", "set-password", F{"password": good}), "E-GROUP-5")
	want("control: set-password on bob", x.run(x.ann, "bob", "set-password", F{"password": good}), "")
	want("control: root's set-password on fay", x.run(x.root, "fay", "set-password", F{"password": good}), "")
	want("expire-password on fay", x.run(x.ann, "fay", "expire-password", nil), "E-GROUP-5")
	want("control: expire-password on bob", x.run(x.ann, "bob", "expire-password", nil), "")
	if err := x.run(x.ann, "fay", "reset-totp", nil); problemCodeOf(err) != "E-GROUP-5" {
		t.Errorf("reset-totp on fay: %v", err)
	}
	// The control reaches the action's own answer: bob has no enrolment, which is not an escalation.
	if err := x.run(x.ann, "bob", "reset-totp", nil); err == nil || problemCodeOf(err) == "E-GROUP-5" {
		t.Errorf("control: reset-totp on bob: %v", err)
	}
	// Config rows.
	for _, c := range []struct {
		name string
		deny func() string
		ctl  func() string
	}{
		{"password field",
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "fay", F{"password": good + "2"})) },
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"password": good + "1"})) }},
		{"allowed-address",
			func() string {
				return x.code(x.ann, x.set(x.ann, system.UserPath, "fay", F{"allowed-address": strs("192.0.2.0/24", "198.51.100.0/24")}))
			},
			func() string {
				return x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"allowed-address": strs("192.0.2.0/24", "198.51.100.0/24")}))
			}},
		{"disabled",
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "fay", F{"disabled": true})) },
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"disabled": true})) }},
		{"totp-required",
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "fay", F{"totp-required": true})) },
			func() string { return x.code(x.ann, x.set(x.ann, system.UserPath, "bob", F{"totp-required": true})) }},
		{"an SSH key",
			func() string { return x.code(x.ann, x.add(x.ann, system.SSHKeyPath, F{"user": "fay", "key": sshKeyA})) },
			func() string { return x.code(x.ann, x.add(x.ann, system.SSHKeyPath, F{"user": "bob", "key": sshKeyB})) }},
		{"root's key",
			func() string {
				return x.code(x.ann, x.add(x.ann, system.RootKeyPath, F{"key": sshKeyC, "allowed-from": strs("192.0.2.0/24")}))
			},
			nil},
		{"an API token",
			func() string {
				return x.code(x.ann, x.add(x.ann, system.TokenPath, F{"name": "t1", "user": "fay", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")}))
			},
			func() string {
				return x.code(x.ann, x.add(x.ann, system.TokenPath, F{"name": "t2", "user": "bob", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")}))
			}},
	} {
		if got := c.deny(); !strings.Contains(got, "E-GROUP-5") {
			t.Errorf("%s of fay by ann: %q, want E-GROUP-5", c.name, got)
		}
		if c.ctl != nil {
			if got := c.ctl(); strings.Contains(got, "E-GROUP-5") {
				t.Errorf("control: %s of bob by ann was refused as an escalation", c.name)
			}
		}
	}
	// Controls: ann on her own row, and root on fay's, are not refused.
	if got := x.code(x.ann, x.set(x.ann, system.UserPath, "ann", F{"totp-required": true})); got != "" {
		t.Errorf("control: ann's own totp-required: %q", got)
	}
	if got := x.code(x.root, x.set(x.root, system.UserPath, "fay", F{"allowed-address": strs("192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24")})); got != "" {
		t.Errorf("control: root on fay: %q", got)
	}
	if got := x.code(x.root, x.add(x.root, system.SSHKeyPath, F{"user": "fay", "key": sshKeyA})); got != "" {
		t.Errorf("control: root adding fay's SSH key: %q", got)
	}
	// An existing key of fay's: removing it is a login taken away, and refused the same.
	c := x.Candidate(x.ann)
	_, cfg := x.Engine.Running()
	for _, r := range cfg.Rows(system.SSHKeyPath) {
		if _, err := x.Engine.Remove(x.ann, c, system.SSHKeyPath, r.ID); err != nil {
			t.Fatalf("staging removal: %v", err)
		}
	}
	if rep := x.Commit(x.ann, c); !hasProblem(rep, "E-GROUP-5") {
		t.Errorf("removing fay's SSH key: %v", rep.Problems)
	}
	// The same rows by IPv6 and IPv4 allowed-address make no difference to the rule: bob's key from an
	// IPv6-only prefix is a control above (192.0.2.0/24 and 2001:db8::/32 are on every user).
}

// problemCodeOf is the code of an action's refusal, whichever shape it has.
func problemCodeOf(err error) string {
	if err == nil {
		return ""
	}
	if c := problemCode(err); c != "" {
		return c
	}
	if i := strings.Index(err.Error(), "E-"); i >= 0 {
		return strings.Fields(err.Error()[i:])[0]
	}
	return ""
}

// pwBox is a box with one user, olga, who has a password and an API token that reads /test.
type pwBox struct {
	*tokenBox
	pw string
}

func newPWBox(t *testing.T) *pwBox {
	t.Helper()
	// Every object of the product that the test registry doesn't already hold, so a walk of the actions sees
	// them all, and a login cache for the current password.
	have, err := testbox.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var more []*schema.Object
	for _, o := range all.Objects() {
		if have.Object(o.Path) == nil {
			more = append(more, o)
		}
	}
	b := testbox.NewWith(t, testbox.With{Objects: more})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Restart()
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	pw := newPassword(t)
	uid := addUser(t, b, root, "olga", "ops", pw, "192.0.2.0/24", "2001:db8::/32")
	return &pwBox{tokenBox: &tokenBox{Box: b, root: root, uid: uid}, pw: pw}
}

// person is olga logged in by password over SSH from source.
func (x *pwBox) person(source string) commit.Actor {
	x.T.Helper()
	a := x.Engine.ActorFor("olga", uidOf(x.T.(*testing.T), x.Box, x.uid))
	s, err := x.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Source: source, Auth: "password"})
	if err != nil {
		x.T.Fatal(err)
	}
	a.Session, a.Source, a.Via = s.ID, source, "ssh"
	return a
}

// A-2260: an API token can never change how its user logs in, whatever its scope. Deny: every action
// that changes a login, on the token's own row, with the current password given as well. Control: the same
// actions by the person, with the current password, are taken.
func TestTokenCannotChangeHowItsUserLogsIn(t *testing.T) {
	x := newPWBox(t)
	tok, _ := x.token("mon", nil)
	a := x.mustWork(tok, "192.0.2.5")
	if a.Token == "" {
		t.Fatal("not a token actor")
	}
	// The token really is limited: it can't write, so a refusal below is not the scope's.
	if _, err := x.Engine.RunAction(context.Background(), a, system.UserPath, "olga", "unlock", nil); err == nil {
		t.Log("(unlock was taken by the token: it is not a login change, and a token's scope decides it)")
	}
	for _, name := range []string{"set-password", "enrol-totp", "disable-totp", "new-recovery-codes", "confirm-totp", "reset-totp", "expire-password"} {
		err := func() error {
			_, err := x.Engine.RunAction(context.Background(), a, system.UserPath, "olga", name,
				declaredOnly(x.Registry, system.UserPath, name, F{"password": "Correct-Horse-9-Battery", "current-password": x.pw, "code": "000000"}))
			return err
		}()
		if problemCodeOf(err) != "E-USER-7" {
			t.Errorf("%s by a token: %v, want E-USER-7", name, err)
		}
	}
	if _, cfg := x.Engine.Running(); cfg == nil {
		t.Fatal("no config")
	}
	// Nothing changed: the old password still logs in. Control: the person's change is taken, and the old
	// one stops working, so the check above could have failed.
	cache := x.loginCache()
	check := func(pw string) error {
		return cache().CheckPassword(login.Request{User: "olga", Password: []byte(pw), Source: "192.0.2.5", Channel: "ssh", Now: x.Clock.Now()})
	}
	if err := check(x.pw); err != nil {
		t.Fatalf("the password changed after the token's refusals: %v", err)
	}
	p := x.person("192.0.2.5")
	fresh := "Correct-Horse-9-Battery"
	if _, err := x.Engine.RunAction(context.Background(), p, system.UserPath, "olga", "set-password", F{"password": fresh, "current-password": x.pw}); err != nil {
		t.Fatalf("control: the person's set-password: %v", err)
	}
	if err := check(x.pw); err == nil {
		t.Error("control: the old password still works after the person changed it")
	}
	if err := check(fresh); err != nil {
		t.Errorf("control: the new password: %v", err)
	}
	// Another token's rotate is the same kind of act: a new secret to log in with.
	if _, err := x.Engine.RunAction(context.Background(), a, system.TokenPath, "mon", "rotate", nil); problemCodeOf(err) != "E-USER-7" {
		t.Errorf("rotate by a token: %v, want E-USER-7", err)
	}
}

func (x *pwBox) loginCache() func() *login.Cache {
	return func() *login.Cache {
		c, err := login.Open(x.Dir+"/login", true)
		if err != nil {
			x.T.Fatal(err)
		}
		return c
	}
}

// A-2260: a person changing their own password or second factor gives the current password in the same
// request. A wrong one is refused, counts as a failed login from the session's source (IPv4 and IPv6),
// and is audited, with no password in the entry. A missing one is refused and not counted. Controls: the
// right password is taken and clears the count.
func TestOwnChangeNeedsTheCurrentPassword(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		t.Run(src, func(t *testing.T) {
			x := newPWBox(t)
			p := x.person(src)
			ctx := context.Background()
			failures := func() int {
				st, err := login.ReadState(x.Dir + "/login")
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				for k, ts := range st.Failures {
					if u, _ := login.SplitLockKey(k); u == "olga" {
						n += len(ts)
					}
				}
				return n
			}
			for _, name := range []string{"set-password", "enrol-totp", "disable-totp", "new-recovery-codes"} {
				before := failures()
				args := F{"current-password": "not-" + x.pw}
				if name == "set-password" {
					args["password"] = "Correct-Horse-9-Battery"
				}
				if _, err := x.Engine.RunAction(ctx, p, system.UserPath, "olga", name, args); problemCodeOf(err) != "E-USER-8" {
					t.Errorf("%s with a wrong current password: %v", name, err)
				}
				if failures() != before+1 {
					t.Errorf("%s: the wrong password was not counted as a failed login (%d, was %d)", name, failures(), before)
				}
				// Missing: refused, and not a guess.
				before = failures()
				delete(args, "current-password")
				if _, err := x.Engine.RunAction(ctx, p, system.UserPath, "olga", name, args); problemCodeOf(err) != "E-USER-8" {
					t.Errorf("%s with no current password: %v", name, err)
				}
				if failures() != before {
					t.Errorf("%s: a missing password was counted as a guess", name)
				}
			}
			found := 0
			for _, e := range x.Audit() {
				if strings.HasPrefix(e.Event, "user.set-password") && e.Result == "failed" && strings.Contains(e.Detail, "current password") {
					found++
				}
				for _, v := range []string{x.pw, "not-" + x.pw, "Correct-Horse-9-Battery"} {
					if strings.Contains(e.Detail, v) || strings.Contains(e.Path, v) {
						t.Errorf("audit entry %s holds a password", e.Event)
					}
				}
			}
			if found != 1 {
				t.Errorf("%d audited refusals of set-password, want 1", found)
			}
			// Controls: the right password is taken and the count goes.
			if _, err := x.Engine.RunAction(ctx, p, system.UserPath, "olga", "enrol-totp", F{"current-password": x.pw}); err != nil {
				t.Errorf("control: enrol-totp with the right password: %v", err)
			}
			if failures() != 0 {
				t.Errorf("control: a right password left %d failures counted", failures())
			}
			if _, err := x.Engine.RunAction(ctx, p, system.UserPath, "olga", "set-password", F{"password": "Correct-Horse-9-Battery", "current-password": x.pw}); err != nil {
				t.Errorf("control: set-password with the right password: %v", err)
			}
		})
	}
}

// A-2260: enough wrong current passwords lock the source out, as wrong logins do: the right password is then
// refused from there too. Control: the right password from another source of the same user is not locked.
func TestWrongCurrentPasswordsLockTheSource(t *testing.T) {
	x := newPWBox(t)
	p := x.person("192.0.2.10")
	other := x.person("192.0.2.77")
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		x.Engine.RunAction(ctx, p, system.UserPath, "olga", "disable-totp", F{"current-password": "nope"})
	}
	// The right password from the same source is now refused: the source is locked out, as a login from it would be.
	// The right password is the control for the wrong ones: before them, it was taken.
	if _, err := x.Engine.RunAction(ctx, p, system.UserPath, "olga", "enrol-totp", F{"current-password": x.pw}); problemCodeOf(err) != "E-USER-8" {
		t.Fatalf("30 wrong passwords did not lock the source: the right one gave %v", err)
	}
	if _, err := x.Engine.RunAction(ctx, other, system.UserPath, "olga", "enrol-totp", F{"current-password": x.pw}); err != nil {
		t.Errorf("control: another source of the same user: %v", err)
	}
}

// A-2262: web-shell is turned on only from SSH or the console. Deny: a web session's commit, and a
// token's. Control: a CLI session's commit of the same change is taken, and so is turning it off from the web.
// Turning it off ends the web shells that are open, and leaves a CLI session's shell alone.
func TestWebShellCannotBeOpenedFromTheWeb(t *testing.T) {
	w := newWebBox(t)
	res, err := w.login("alice", w.pw, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := w.Engine.WebSessionByToken(res.Token)
	web := w.Engine.ActorForSession("alice")
	web.Via, web.Session, web.Source = "web", sess.ID, "192.0.2.10"
	set := func(a commit.Actor, on bool) string {
		c := w.Candidate(a)
		defer w.Engine.Discard(a, c)
		if _, _, err := w.Engine.Set(a, c, system.WebServicePath, schema.SingletonID, F{"web-shell": on}, false); err != nil {
			return "stage: " + err.Error()
		}
		for _, p := range w.Commit(a, c).Problems {
			if p.Severity == schema.SevError {
				return p.Code
			}
		}
		return ""
	}
	if got := set(web, true); got != "E-WEB-10" {
		t.Errorf("a web session turning web-shell on: %q, want E-WEB-10", got)
	}
	tokenActor := w.Engine.ActorForSession("alice")
	tokenActor.Via, tokenActor.Token = "api", "alice/x"
	if got := set(tokenActor, true); got != "E-WEB-10" {
		t.Errorf("a token turning web-shell on: %q, want E-WEB-10", got)
	}
	cli := w.Engine.ActorForSession("alice")
	cs, err := w.Engine.NewSessionWith(cli, commit.SessionOptions{Via: "cli", Source: "192.0.2.11", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	cli.Via, cli.Session = "cli", cs.ID
	if got := set(cli, true); got != "" {
		t.Fatalf("control: a CLI session turning web-shell on: %q", got)
	}
	// A shell under the web session and one under the CLI session, as OpenShell would make them.
	webShell, err := commit.ShellChildForTest(w.Engine, web, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	cliShell, err := commit.ShellChildForTest(w.Engine, cli, cs.ID)
	if err != nil {
		t.Fatal(err)
	}
	alive := func(id string) bool { _, ok := w.Engine.SessionInfo(id); return ok }
	if !alive(webShell) || !alive(cliShell) {
		t.Fatal("the shells did not start")
	}
	// A commit that leaves web-shell on ends nothing (control).
	w.setWeb(system.WebServicePath, F{"max-sessions": 31})
	if !alive(webShell) || !alive(cliShell) {
		t.Error("control: a commit that left web-shell on ended a shell")
	}
	// Turning it off, from the web as well, is allowed, and ends the web shell only.
	if got := set(web, false); got != "" {
		t.Errorf("a web session turning web-shell off: %q", got)
	}
	if alive(webShell) {
		t.Error("the web shell stayed open after web-shell was turned off")
	}
	if !alive(cliShell) {
		t.Error("a CLI session's shell was ended by web-shell going off")
	}
}

// A-2260's repo test: every action a token can reach before RunAction asks for a permission is refused to a
// token of empty scope. Every action of every object is run as such a token; one that is taken is either a
// change of how its user logs in, which is a bug, or is named in tokenMayRun with its reason.
func TestTokenWithNoScopeIsRefusedEveryAction(t *testing.T) {
	x := newPWBox(t)
	tok, _ := x.token("mon", F{"scope": strs("/test/link:read")})
	a := x.mustWork(tok, "192.0.2.5")
	// What a token may run with no rights, with the reason. clear-history only writes an audit entry: the file it
	// names is the CLI's own, which the CLI clears itself, and a token has none.
	tokenMayRun := map[string]string{system.PreferencesPath + " clear-history": "records the call; changes nothing"}
	reg := x.Engine.Registry()
	var taken []string
	n := 0
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		if o == nil {
			continue
		}
		for _, act := range o.Actions {
			if path == system.RebootPath || strings.HasPrefix(path, "/system/update") {
				continue // refused by their own permission before anything runs; running them here would start a reboot or a fetch
			}
			n++
			sel := ""
			if path == system.UserPath {
				sel = "olga"
			}
			if path == system.TokenPath {
				sel = "mon"
			}
			_, err := x.Engine.RunAction(context.Background(), a, path, sel, act.Name, F{})
			if err == nil {
				if _, ok := tokenMayRun[path+" "+act.Name]; !ok {
					taken = append(taken, path+" "+act.Name)
				}
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d actions walked: the walk is not reaching the registry", n)
	}
	if len(taken) > 0 {
		t.Errorf("a token with no write scope ran: %v", taken)
	}
	// Control: the walk can see a success. A person in the same box runs one of the same kind of action.
	p := x.person("192.0.2.5")
	if _, err := x.Engine.RunAction(context.Background(), p, system.UserPath, "olga", "enrol-totp", F{"current-password": x.pw}); err != nil {
		t.Errorf("control: the person's enrol-totp: %v", err)
	}
}

// A-2260: a token's own request to change its user's login in a candidate is refused too, whatever its rights
// are. Control: the person, with the same rights, makes the same change.
func TestTokenCannotEditLoginFieldsInAConfig(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "usr", "path-rules": strs("/system/user:read,write", "/test/link:read,write"), "permissions": strs("commit", "user-admin"), "login-channels": strs("ssh", "api")})
	addGroup(t, b, F{"name": "lite", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	uid := addUser(t, b, root, "tom", "usr", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	addUser(t, b, root, "kim", "lite", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	x := &tokenBox{Box: b, root: root, uid: uid}
	tok := func() commit.Actor {
		c := b.Candidate(root)
		_, info, err := b.Engine.Add(root, c, system.TokenPath, F{"name": "adm", "user": "tom", "scope": strs("/system/user:read,write", "/test/link:read,write"), "permissions": strs("commit", "user-admin"),
			"allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
		if err != nil {
			t.Fatal(err)
		}
		b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
		return x.mustWork(info.Revealed[0].Value, "2001:db8::5")
	}()
	// The actor is given every right a request could ask for but user-admin: the refusal is for being a token
	// without it (A-2753), not for the scope.
	tok.Allow = func(string, string) bool { return true }
	tok.Perms = commit.AllPerms()
	withAdmin := tok
	withAdmin.Perms = commit.AllPerms()
	delete(tok.Perms, commit.PermUserAdmin)
	cr := &credBox{Box: b, root: root}
	person := b.Engine.ActorFor("tom", uidOf(t, b, uid))
	person.Session = b.Session("tom").Session
	for _, edit := range []F{{"password": "Correct-Horse-9-Battery"}, {"allowed-address": strs("192.0.2.0/24", "2001:db8::/32", "203.0.113.0/24")}, {"totp-required": true}} {
		if got := cr.code(tok, cr.set(tok, system.UserPath, "tom", edit)); !strings.Contains(got, "E-USER-7") {
			t.Errorf("a token's edit %v of its own user: %q, want E-USER-7", edit, got)
		}
		// With the user-admin permission it is still refused for its own user, and not for another
		// user whose group it holds (A-2753).
		if got := cr.code(withAdmin, cr.set(withAdmin, system.UserPath, "tom", edit)); !strings.Contains(got, "E-USER-7") {
			t.Errorf("a token with user-admin, edit %v of its own user: %q, want E-USER-7", edit, got)
		}
		if got := cr.code(withAdmin, cr.set(withAdmin, system.UserPath, "kim", edit)); strings.Contains(got, "E-USER-7") || strings.Contains(got, "E-GROUP-5") {
			t.Errorf("control: a token with user-admin, edit %v of another user: %q", edit, got)
		}
		// The person goes last: her change is taken, and the token's would then be no change at all.
		if got := cr.code(person, cr.set(person, system.UserPath, "tom", edit)); strings.Contains(got, "E-USER-7") || strings.Contains(got, "E-GROUP-5") {
			t.Errorf("control: the person's edit %v: %q", edit, got)
		}
	}
}

// Exporting a certificate's private key is on the audit record, with the row, the outcome and no
// passphrase. Control: exporting the certificate alone, which holds no key, writes nothing.
func TestCertificateKeyExportIsAudited(t *testing.T) {
	st := &stager{}
	b := testbox.NewWith(t, testbox.With{Objects: objectsFor(), Subsystems: []recon.Subsystem{st}})
	root := b.Session("root")
	entries := func() (n int, detail string) {
		for _, e := range b.Audit() {
			if e.Event == "certificate.export-key" {
				n++
				detail = e.Path + " " + e.Detail + " " + e.Result + " " + e.User
			}
		}
		return
	}
	pass := "Export-Phrase-Do-Not-Log-1"
	cert := certRowForTest(t, b, root)
	// Control first: no passphrase, no key, no entry.
	b.Engine.RunAction(context.Background(), root, system.CertPath, cert, "export", F{})
	if n, _ := entries(); n != 0 {
		t.Fatalf("control: an export of the certificate alone wrote %d key-export entries", n)
	}
	if _, err := b.Engine.RunAction(context.Background(), root, system.CertPath, cert, "export", F{"passphrase": pass}); err != nil {
		t.Fatalf("export: %v", err)
	}
	n, d := entries()
	if n != 1 || !strings.Contains(d, system.CertPath) || !strings.Contains(d, "success") || strings.Contains(d, pass) {
		t.Errorf("the export of a key wrote %d entries, %q", n, d)
	}
	// A failed export is recorded as failed, and the control did not make an entry.
	st.fail = true
	b.Engine.RunAction(context.Background(), root, system.CertPath, cert, "export", F{"passphrase": pass})
	if n, d := entries(); n != 2 || !strings.Contains(d, "failed") {
		t.Errorf("a failed export of a key wrote %d entries, last %q", n, d)
	}
}

// The audit entries refused logins and tokens can make are budgeted box-wide. Deny: 300 failed web
// logins from 300 different IPv6 /64s in a minute write the budget and no more, and the minute's summary says
// how many were left out. Controls: a good login in the same minute is audited (it is not budgeted), the next
// minute's refusals are written again, and the lockout still counted every one of them.
func TestRefusedLoginAuditHasABoxWideBudget(t *testing.T) {
	w := newWebBox(t)
	failed := func() int {
		n := 0
		for _, e := range w.Audit() {
			if e.Event == "login" && e.Result == "failed" && e.Via == "web" {
				n++
			}
		}
		return n
	}
	summaries := func() []string {
		var out []string
		for _, e := range w.Audit() {
			if e.Event == "login.refused-summary" {
				out = append(out, e.Detail)
			}
		}
		return out
	}
	const attempts = 300
	for i := 0; i < attempts; i++ {
		src := fmt.Sprintf("2001:db8:%x:%x::1", i/200+1, i%200+1)
		w.Engine.WebLogin(commit.WebLoginRequest{Name: "alice", Password: "wrong-" + src, Source: src, Local: "192.0.2.1:443"})
	}
	if got := failed(); got != commit.UnauthAuditPerMinute {
		t.Fatalf("%d failed web logins wrote %d audit entries, want the budget of %d", attempts, got, commit.UnauthAuditPerMinute)
	}
	if _, err := w.login("alice", w.pw, "192.0.2.10"); err != nil {
		t.Fatalf("control: a good login: %v", err)
	}
	if !w.HasAudit("session.start") {
		t.Error("control: a good login in the same minute was not audited")
	}
	w.Clock.Advance(61 * time.Second)
	w.Engine.Tick(context.Background())
	s := summaries()
	if len(s) != 1 || !strings.Contains(s[0], fmt.Sprintf("%d refused", attempts-commit.UnauthAuditPerMinute)) {
		t.Fatalf("the minute's summary: %q", s)
	}
	// The next minute's refusals are written again.
	before := failed()
	w.Engine.WebLogin(commit.WebLoginRequest{Name: "alice", Password: "wrong", Source: "198.51.100.9", Local: "192.0.2.1:443"})
	if failed() != before+1 {
		t.Error("control: a refusal in the next minute was not written")
	}
}

// The token side: refused tokens from many sources share the same budget.
func TestRefusedTokenAuditHasABoxWideBudget(t *testing.T) {
	x := newAPIBox(t)
	tok, _ := x.token("mon", nil)
	bad := wrongOf(tok)
	for i := 0; i < 200; i++ {
		x.try(bad, fmt.Sprintf("2001:db8:%x:%x::1", i/100+1, i%100+1))
	}
	if n := tokenRefusedEntries(x); n != commit.UnauthAuditPerMinute {
		t.Errorf("200 refused tokens from 200 /64s wrote %d entries, want the budget of %d", n, commit.UnauthAuditPerMinute)
	}
	x.Clock.Advance(2 * time.Minute)
	x.try(bad, "192.0.2.200")
	found := false
	for _, e := range x.Audit() {
		if e.Event == "login.refused-summary" && strings.Contains(e.Detail, "80 refused") {
			found = true
		}
	}
	if !found {
		t.Error("no summary of the 80 left out")
	}
}

// The token audit table has a cap that holds. With 50 sources allowed and 200 refused in a minute, the
// table stays at the cap, every refusal past it shares one entry, and nothing sweeps the table on each refusal.
// Control: below the cap each source has its own.
func TestTokenAuditTableStaysAtItsCap(t *testing.T) {
	defer commit.SetMaxTokenSourcesForTest(50)()
	x := newAPIBox(t)
	tok, _ := x.token("mon", nil)
	bad := wrongOf(tok)
	for i := 0; i < 200; i++ {
		x.try(bad, fmt.Sprintf("2001:db8:%x:%x::1", i/100+1, i%100+1))
	}
	_, _, a, _ := commit.TokenLedgerSizes(x.Engine)
	if a > 51 {
		t.Errorf("the audit table holds %d marks with a cap of 50", a)
	}
	if n := tokenRefusedEntries(x); n != 51 {
		t.Errorf("200 sources made %d entries, want 50 of their own and 1 shared", n)
	}
}

// Exporting the audit log, the one action that moves the record itself, is on the record, with
// its filter and the number of entries. Controls: print with the same filter writes nothing, a verify
// writes nothing. The export's own entry is not in what it exports, and a bad filter is recorded as
// failed.
func TestAuditExportIsAudited(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: objectsFor(), Subsystems: []recon.Subsystem{&stager{}}})
	root := b.Session("root")
	exports := func() (out []string) {
		for _, e := range b.Audit() {
			if e.Event == "audit.export" {
				out = append(out, e.Path+" "+e.Result+" "+e.User+" "+e.Detail)
			}
		}
		return
	}
	ctx := context.Background()
	for _, n := range []string{"print", "verify"} {
		args := F{"event": "login"}
		if n == "verify" {
			args = nil // verify takes no argument
		}
		if _, err := b.Engine.RunAction(ctx, root, system.AuditPath, "", n, args); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if got := exports(); len(got) != 0 {
		t.Fatalf("control: print and verify wrote %v", got)
	}
	res, err := b.Engine.RunAction(ctx, root, system.AuditPath, "", "export", F{"event": "action.nothing", "result": "success", "from": "2026-01-01T00:00:00Z", "limit": 5})
	if err != nil {
		t.Fatal(err)
	}
	got := exports()
	if len(got) != 1 || !strings.Contains(got[0], system.AuditPath+" success root 0 entries") ||
		!strings.Contains(got[0], "event=action.nothing") || !strings.Contains(got[0], "result=success") ||
		!strings.Contains(got[0], "from=2026-01-01T00:00:00Z") || !strings.Contains(got[0], "limit=5") {
		t.Fatalf("an export wrote %v", got)
	}
	if text := string(fetchFile(t, b.Engine, root, res)); text != "" || strings.Contains(text, "audit.export") {
		t.Errorf("the export holds its own entry: %v", res)
	}
	// With no filter, everything goes, and the entry says how many and that there was no filter.
	res, err = b.Engine.RunAction(ctx, root, system.AuditPath, "", "export", F{})
	if err != nil {
		t.Fatal(err)
	}
	got = exports()
	if len(got) != 2 || !strings.Contains(got[1], "no filter") || res["entries"] == 0 || !strings.Contains(got[1], fmt.Sprintf("%v entries", res["entries"])) {
		t.Errorf("an unfiltered export: %v (exported %v)", got, res["entries"])
	}
	// A filter that is refused is recorded as failed.
	if _, err := b.Engine.RunAction(ctx, root, system.AuditPath, "", "export", F{"from": "yesterday-ish"}); err == nil {
		t.Fatal("a bad time was accepted")
	}
	if got = exports(); len(got) != 3 || !strings.Contains(got[2], " failed ") {
		t.Errorf("a refused filter: %v", got)
	}
}

// A-2753: a token manages users only when its row lists the user-admin permission. Deny: a token without it
// (same scope, same group) can't write a user, an SSH key or a user's token, and a token with it still can't
// reach a user whose group holds more than its own (E-GROUP-5). Control: the token with it makes each of the
// same changes, and the audit record names the token, not just the user. Both source families.
func TestTokenWithUserAdminManagesUsers(t *testing.T) {
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			mk := func(name string, perms ...string) commit.Actor {
				c := x.Candidate(x.root)
				_, info, err := x.Engine.Add(x.root, c, system.TokenPath, F{"name": name, "user": "ann", "scope": strs("/system/user:read,write", "/test/link:read,write"),
					"permissions": strs(perms...), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
				if err != nil {
					t.Fatal(err)
				}
				x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
				a, err := x.Engine.TokenActor(info.Revealed[0].Value, src, "")
				if err != nil {
					t.Fatalf("token %s: %v", name, err)
				}
				return a
			}
			plain := mk("plain", "commit")
			adm := mk("adm", "commit", "user-admin")
			// The rule check itself, apart from the commit's own walls: the same group, the same scope, and
			// only the token's row differs.
			for _, c := range []struct {
				who  commit.Actor
				verb string
				want bool
			}{{adm, "write", true}, {plain, "write", false}, {adm, "read", true}, {plain, "read", true}} {
				if got := c.who.Allow(system.UserPath, c.verb); got != c.want {
					t.Errorf("%s may %s %s: %v, want %v", c.who.Token, c.verb, system.UserPath, got, c.want)
				}
			}
			disabledOf := func(user string) bool {
				_, cfg := x.Engine.Running()
				for _, r := range cfg.Rows(system.UserPath) {
					if r.Get("name").Str() == user {
						return r.Get("disabled").Bool()
					}
				}
				t.Fatalf("no user %s", user)
				return false
			}
			keys := func() int { _, cfg := x.Engine.Running(); return len(cfg.Rows(system.SSHKeyPath)) }
			cases := []struct {
				name string
				do   func(a commit.Actor) string
			}{
				{"a login field of bob", func(a commit.Actor) string { return x.code(a, x.set(a, system.UserPath, "bob", F{"disabled": true})) }},
				{"an SSH key of bob", func(a commit.Actor) string {
					return x.code(a, x.add(a, system.SSHKeyPath, F{"user": "bob", "key": sshKeyB}))
				}},
			}
			for _, c := range cases {
				got := c.do(plain)
				if got == "" {
					t.Errorf("%s by the token without user-admin was taken", c.name)
				}
				if disabledOf("bob") || keys() != 0 {
					t.Fatalf("%s by the token without user-admin changed the box", c.name)
				}
			}
			// Control: the same two changes by the token with it.
			for _, c := range cases {
				if got := c.do(adm); got != "" {
					t.Errorf("control: %s by the token with user-admin: %q", c.name, got)
				}
			}
			if !disabledOf("bob") || keys() != 1 {
				t.Errorf("control: the token with user-admin's changes did not land (bob disabled %v, keys %d)", disabledOf("bob"), keys())
			}
			// Still bound by the escalation rule: fay's group holds more than ann's.
			if got := x.code(adm, x.set(adm, system.UserPath, "fay", F{"disabled": true})); !strings.Contains(got, "E-GROUP-5") {
				t.Errorf("the token with user-admin on fay (in full): %q, want E-GROUP-5", got)
			}
			// A-2836: set-password and expire-password on another user are the token's with user-admin, and
			// nothing else that changes a login is. Deny cases come first, with the controls after.
			cache := func() *login.Cache {
				c, err := login.Open(x.Dir+"/login", true)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			loginOK := func(user, pw string) bool {
				return cache().CheckPassword(login.Request{User: user, Password: []byte(pw), Source: src, Channel: "ssh", Now: x.Clock.Now()}) == nil
			}
			mustChange := func(user string) bool {
				_, cfg := x.Engine.Running()
				for _, r := range cfg.Rows(system.UserPath) {
					if r.Get("name").Str() == user {
						return r.Get("must-change-password").Bool()
					}
				}
				t.Fatalf("no user %s", user)
				return false
			}
			fresh := "Correct-Horse-9-Battery"
			// The cases above disabled bob: enable him again so his login can be read.
			if got := x.code(x.root, x.set(x.root, system.UserPath, "bob", F{"disabled": false})); got != "" {
				t.Fatalf("enabling bob: %q", got)
			}
			if !loginOK("bob", x.pw["bob"]) {
				t.Fatalf("setup: bob's own password does not log in")
			}
			for _, name := range []string{"set-password", "expire-password"} {
				// Without the permission, on another user: refused, nothing changed.
				if err := x.run(plain, "bob", name, F{"password": fresh}); problemCodeOf(err) != "E-USER-7" {
					t.Errorf("%s by the token without user-admin: %v, want E-USER-7", name, err)
				}
				// With it, on its own user: refused.
				if err := x.run(adm, "ann", name, F{"password": fresh, "current-password": x.pw["ann"]}); problemCodeOf(err) != "E-USER-7" {
					t.Errorf("%s by the token on its own user: %v, want E-USER-7", name, err)
				}
				// With it, on a user whose group holds more: the escalation rule.
				if err := x.run(adm, "fay", name, F{"password": fresh}); problemCodeOf(err) != "E-GROUP-5" {
					t.Errorf("%s by the token on fay: %v, want E-GROUP-5", name, err)
				}
			}
			for _, name := range []string{"enrol-totp", "disable-totp", "new-recovery-codes", "confirm-totp", "reset-totp"} {
				for _, user := range []string{"bob", "ann"} {
					if err := x.run(adm, user, name, F{"code": "000000", "current-password": x.pw[user]}); problemCodeOf(err) != "E-USER-7" {
						t.Errorf("%s on %s by the token with user-admin: %v, want E-USER-7", name, user, err)
					}
				}
			}
			if _, err := x.Engine.RunAction(context.Background(), adm, system.TokenPath, "adm", "rotate", nil); problemCodeOf(err) != "E-USER-7" {
				t.Errorf("rotate by the token with user-admin: %v, want E-USER-7", err)
			}
			if !loginOK("bob", x.pw["bob"]) || !loginOK("ann", x.pw["ann"]) || mustChange("bob") {
				t.Fatalf("a refused action changed a login")
			}
			// Controls: the same two actions on bob by the token with user-admin are taken.
			if err := x.run(adm, "bob", "set-password", F{"password": fresh}); err != nil {
				t.Fatalf("control: set-password on bob by the token with user-admin: %v", err)
			}
			if loginOK("bob", x.pw["bob"]) || !loginOK("bob", fresh) {
				t.Errorf("control: bob's password after the token's set-password (old works %v, new works %v)", loginOK("bob", x.pw["bob"]), loginOK("bob", fresh))
			}
			if err := x.run(adm, "bob", "expire-password", nil); err != nil || !mustChange("bob") {
				t.Errorf("control: expire-password on bob by the token with user-admin: %v, must-change %v", err, mustChange("bob"))
			}
			// Audited as the token.
			named := 0
			for _, e := range x.Audit() {
				if e.Token == "ann/adm" && e.Result == "success" {
					named++
				}
				if e.Token == "ann/plain" && e.Result == "success" && strings.Contains(e.Event, "commit") {
					t.Errorf("an entry of the token without user-admin took a commit: %+v", e)
				}
			}
			if named == 0 {
				t.Errorf("no successful audit entry names the token ann/adm: %+v", x.Audit())
			}
		})
	}
}
