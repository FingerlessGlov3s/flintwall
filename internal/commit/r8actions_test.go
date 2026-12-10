package commit_test

import (
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// Two read actions answer only within what their caller may read. A reader whose rules
// allow /system/logging and /routing/bird and nothing else is refused /system/logging/action show (it is the
// log's lines, read on /log) and /routing/bird show-config (every peer, area and filter, read on /routing),
// E-PERM. Control: a reader whose rules also allow /log and /routing passes the permission and meets what is
// next (here no row, or no routing daemon in the test box).
func TestReadActionsAnswerWithinTheirReadRight(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{plainRefs(system.LoggingAction), plainRefs(routing.Bird)}})
	reader := func(prefixes ...string) commit.Actor {
		allow := func(path, verb string) bool {
			if verb != "read" {
				return false
			}
			for _, p := range prefixes {
				if path == p || strings.HasPrefix(path, p+"/") {
					return true
				}
			}
			return false
		}
		return commit.Actor{User: "rita", Via: "ssh", Perms: map[commit.Perm]bool{commit.PermRead: true}, Allow: allow, AllowPlain: allow}
	}
	narrow := reader("/system/logging", "/routing/bird")
	wide := reader("/system/logging", "/routing", "/log")
	for _, c := range []struct{ path, sel, name string }{
		{system.LoggingActionPath, "mem", "show"},
		{routing.BirdPath, "", "show-config"},
	} {
		_, err := b.Engine.RunAction(t.Context(), narrow, c.path, c.sel, c.name, nil)
		if problemCode(err) != "E-PERM" {
			t.Errorf("%s %s by a reader of the path alone: %v, want E-PERM", c.path, c.name, err)
		}
		_, err = b.Engine.RunAction(t.Context(), wide, c.path, c.sel, c.name, nil)
		if problemCode(err) == "E-PERM" {
			t.Errorf("control: %s %s by a reader of both: %v", c.path, c.name, err)
		}
	}
}

// The actions the engine runs itself do what their declaration says: for each, and for a person
// with read only (bob, in peers), a user-admin who is not in full (ann), a user in full (fay) and a token with
// user-admin (ann's), on their own row and on another's, the engine refuses for a permission exactly when the
// declaration (Needs, Also, the path's verb, OwnRow, OwnRowOnly, NoToken, TokenNotOwn) says it does. A refusal
// for a permission is E-PERM, E-USER-7 or E-GROUP-5; any other answer (done, a missing password, no such row)
// passed the permission. Scope: a row action with no row and an object action with one are refused. IPv4 and
// IPv6 sources for the token.
func TestEngineActionsDoWhatTheyDeclare(t *testing.T) {
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		t.Run(src, func(t *testing.T) {
			x := newCredBox(t)
			tok := x.p5Token("adm", "ann", src, strs("/system/user:read,write", "/test/link:read,write"), "commit", "user-admin")
			actors := map[string]commit.Actor{"bob": x.bob, "ann": x.ann, "fay": x.fay, "ann's token": tok}
			reg := x.Registry
			type act struct {
				path, name string
				args       map[string]any
				rows       bool // a row action: run on the actor's own row and on another's
			}
			acts := []act{
				{system.UserPath, "set-password", map[string]any{"password": "Correct-Horse-9-Battery"}, true},
				{system.UserPath, "expire-password", nil, true},
				{system.UserPath, "enrol-totp", nil, true},
				{system.UserPath, "confirm-totp", map[string]any{"code": "000000"}, true},
				{system.UserPath, "disable-totp", nil, true},
				{system.UserPath, "new-recovery-codes", nil, true},
				{system.UserPath, "reset-totp", nil, true},
				{system.GroupPath, "builtins", nil, false},
				{system.GroupPath, "check", map[string]any{"user": "bob", "permission": "commit"}, false},
				{system.AuditPath, "verify", nil, false},
			}
			declOf := func(path, name string) schema.Action {
				for _, d := range reg.Object(path).Actions {
					if d.Name == name {
						return d
					}
				}
				t.Fatalf("%s has no action %s", path, name)
				return schema.Action{}
			}
			allows := func(d schema.Action, path string, a commit.Actor, own bool) bool {
				token := a.Token != ""
				switch {
				case d.NoToken && token, d.TokenNotOwn && token && own, d.OwnRowOnly && !own:
					return false
				case d.OwnRow && own:
					return true
				}
				verb := "write"
				if d.ReadOnly || d.NeedsOf() == "read" {
					verb = "read"
				}
				if !a.Can(commit.Perm(d.NeedsOf())) || a.Allow != nil && !a.Allow(path, verb) {
					return false
				}
				for _, n := range d.Also {
					if n.When == "" && !a.Can(commit.Perm(n.Perm)) {
						return false
					}
				}
				return true
			}
			forbidden := func(err error) bool {
				var ce *commit.Error
				if !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
					return false
				}
				c := problemCode(err)
				return c == "E-PERM" || c == "E-USER-7" || c == "E-GROUP-5"
			}
			yes, no := 0, 0
			for _, ac := range acts {
				d := declOf(ac.path, ac.name)
				for who, a := range actors {
					sels := map[string]bool{"": false}
					if ac.rows {
						// Own row, and bob's (whose group every caller here but bob holds everything of) or ann's for bob.
						other := "bob"
						if a.User == "bob" {
							other = "ann"
						}
						sels = map[string]bool{a.User: true, other: false}
					}
					for sel, own := range sels {
						args := map[string]any{}
						for k, v := range ac.args {
							args[k] = v
						}
						_, err := x.Engine.RunAction(t.Context(), a, ac.path, sel, ac.name, args)
						want := allows(d, ac.path, a, own)
						if want {
							yes++
						} else {
							no++
						}
						if got := !forbidden(err); got != want {
							t.Errorf("%s %s by %s on %q: allowed=%v (%v), the declaration says %v", ac.path, ac.name, who, sel, got, err, want)
						}
					}
				}
			}
			if yes < 10 || no < 10 {
				t.Errorf("the walk allowed %d and refused %d: it can't tell the two apart", yes, no)
			}
			// Scope.
			if _, err := x.Engine.RunAction(t.Context(), x.fay, system.UserPath, "", "unlock", nil); problemCode(err) != "E-REQUIRED" {
				t.Errorf("a row action with no row: %v, want E-REQUIRED", err)
			}
			if _, err := x.Engine.RunAction(t.Context(), x.fay, system.GroupPath, "full", "builtins", nil); problemCode(err) != "E-ACTION-SCOPE" {
				t.Errorf("an object action on a row: %v, want E-ACTION-SCOPE", err)
			}
			if _, err := x.Engine.RunAction(t.Context(), x.fay, system.GroupPath, "", "builtins", nil); err != nil {
				t.Errorf("control: the object action on the object: %v", err)
			}
		})
	}
}
