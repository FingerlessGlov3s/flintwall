package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The other routes from the web to a shell login and a token made or rotated from the web,
// the owner's answer A-3934: each asks fay's web session and its terminal for her current password, refused with
// none and with a wrong one (E-USER-8). Controls: her right password, the same from SSH with none, and the same
// change for a user who reaches no shell (rita, in read). Both families.
func TestWebRuleCountsTheOtherRoutes(t *testing.T) {
	// Each case has fresh boxes: the wrong passwords given count toward fay's lockout.
	box := func(t *testing.T, f termFamily) *guardBox {
		x := newGuardBox(t, f)
		addUser(t, x.Box, x.root, "gus", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
		addUser(t, x.Box, x.root, "rita", "read", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
		addGroup(t, x.Box, F{"name": "ops", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit"), "login-channels": strs("ssh")})
		addUser(t, x.Box, x.root, "eve", "ops", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
		return x
	}
	act := func(t *testing.T, x *guardBox, a commit.Actor, path, sel, name, pw string) string {
		args := map[string]any{}
		if name == "set-password" {
			args["password"] = "Correct-Horse-9-Battery-" + sel
		}
		if pw != "" {
			args["current-password"] = pw
		}
		_, err := x.Engine.RunAction(t.Context(), a, path, sel, name, args)
		return problemCode(err)
	}
	for _, f := range termFamilies {
		// set-password and reset-totp on another user who reaches a shell.
		for _, name := range []string{"set-password", "reset-totp"} {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				for _, who := range []string{"web", "terminal"} {
					x := box(t, f)
					a := map[string]commit.Actor{"web": x.web, "terminal": x.term}[who]
					for _, pw := range []string{"", "Wrong-Password-1-Nope"} {
						if got := act(t, x, a, system.UserPath, "gus", name, pw); got != "E-USER-8" {
							t.Errorf("%s from the %s on gus, password %q: %q, want E-USER-8", name, who, pw, got)
						}
					}
					if got := act(t, x, a, system.UserPath, "gus", name, x.pw); got == "E-USER-8" {
						t.Errorf("control: %s from the %s on gus with the password: %q", name, who, got)
					}
					if got := act(t, x, a, system.UserPath, "rita", name, ""); got == "E-USER-8" {
						t.Errorf("control: %s from the %s on rita, who reaches no shell: %q", name, who, got)
					}
					if got := act(t, x, x.fay, system.UserPath, "gus", name, ""); got == "E-USER-8" {
						t.Errorf("control: %s from SSH on gus: %q", name, got)
					}
				}
			})
		}
		// A group with members comes to reach a shell or a new channel; a disabled shell user is enabled; a token
		// is made.
		cases := map[string]struct {
			before func(x *guardBox)
			edit   func(x *guardBox) func(commit.Actor, string) error
		}{
			"a shell for a group with members": {nil, func(x *guardBox) func(commit.Actor, string) error {
				return x.setRow(system.GroupPath, "ops", F{"permissions": strs("commit", "shell")})
			}},
			"a new channel for a shell group with members": {func(x *guardBox) {
				x.wantApplied(x.T.(*testing.T), "a shell for ops from SSH", x.fay, "", x.setRow(system.GroupPath, "ops", F{"permissions": strs("commit", "shell")}))
			}, func(x *guardBox) func(commit.Actor, string) error {
				return x.setRow(system.GroupPath, "ops", F{"login-channels": strs("ssh", "console")})
			}},
			"enabling a shell user": {func(x *guardBox) {
				x.wantApplied(x.T.(*testing.T), "disabling gus from SSH", x.fay, "", x.setRow(system.UserPath, "gus", F{"disabled": true}))
			}, func(x *guardBox) func(commit.Actor, string) error {
				return x.setRow(system.UserPath, "gus", F{"disabled": false})
			}},
			"a token": {nil, func(x *guardBox) func(commit.Actor, string) error {
				return func(a commit.Actor, c string) error {
					_, _, err := x.Engine.Add(a, c, system.TokenPath, F{"name": "late", "user": "fay", "scope": strs("/test/link:read"),
						"permissions": strs("commit"), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
					return err
				}
			}},
		}
		for what, cs := range cases {
			t.Run(f.name+"/"+what, func(t *testing.T) {
				for _, who := range []string{"web", "terminal"} {
					x := box(t, f)
					if cs.before != nil {
						cs.before(x)
					}
					a := map[string]commit.Actor{"web": x.web, "terminal": x.term}[who]
					for _, pw := range []string{"", "Wrong-Password-1-Nope"} {
						x.wantRefused(t, what+" from the "+who+", password "+pw, "E-USER-8", a, pw, cs.edit(x))
					}
					x.wantApplied(t, what+" from the "+who+" with the password", a, x.pw, cs.edit(x))
				}
				y := box(t, f)
				if cs.before != nil {
					cs.before(y)
				}
				y.wantApplied(t, what+" from SSH with none", y.fay, "", cs.edit(y))
			})
		}
		// Rotating a token.
		t.Run(f.name+"/rotate", func(t *testing.T) {
			for _, who := range []string{"web", "terminal"} {
				x := box(t, f)
				x.token("late", "fay", f.src, strs("/test/link:read"), "commit")
				a := map[string]commit.Actor{"web": x.web, "terminal": x.term}[who]
				for _, pw := range []string{"", "Wrong-Password-1-Nope"} {
					if got := act(t, x, a, system.TokenPath, "late", "rotate", pw); got != "E-USER-8" {
						t.Errorf("rotate from the %s, password %q: %q, want E-USER-8", who, pw, got)
					}
				}
				if got := act(t, x, a, system.TokenPath, "late", "rotate", x.pw); got != "" {
					t.Errorf("control: rotate from the %s with the password: %q", who, got)
				}
				if got := act(t, x, x.fay, system.TokenPath, "late", "rotate", ""); got != "" {
					t.Errorf("control: rotate from SSH: %q", got)
				}
			}
		})
	}
}

// must-change-password is a credential field: a token of fay, with user-admin, can't set it back to
// no on her own row after an administrator expired her password (E-USER-7). Control: the same token on ned's
// row, whose group it holds everything of, is taken. Both families.
func TestTokenCantUndoItsOwnUsersExpiredPassword(t *testing.T) {
	for _, f := range termFamilies {
		t.Run(f.name, func(t *testing.T) {
			x := newGuardBox(t, f)
			for _, u := range []string{"fay", "ned"} {
				if _, err := x.Engine.RunAction(t.Context(), x.root, system.UserPath, u, "expire-password", nil); err != nil {
					t.Fatal(err)
				}
			}
			undo := func(u string) func(commit.Actor, string) error {
				return x.setRow(system.UserPath, u, F{"must-change-password": false})
			}
			x.wantRefused(t, "fay's token on her own row", "E-USER-7", x.fayToken, "", undo("fay"))
			if _, cfg := x.Engine.Running(); !userField(cfg, "fay", "must-change-password").Bool() {
				t.Fatal("the expiry was undone")
			}
			x.wantApplied(t, "fay's token on ned's row", x.fayToken, "", undo("ned"))
		})
	}
}

func (x *guardBox) setRow(path, sel string, f F) func(a commit.Actor, c string) error {
	return func(a commit.Actor, c string) error {
		_, _, err := x.Engine.Set(a, c, path, sel, f, false)
		return err
	}
}

func userField(cfg *schema.Config, name, field string) schema.Value {
	for _, u := range cfg.Rows(system.UserPath) {
		if strings.EqualFold(u.Get("name").Str(), name) {
			return u.Get(field)
		}
	}
	return schema.Value{}
}
