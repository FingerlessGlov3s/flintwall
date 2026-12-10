package commit_test

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
)

// keyOnly opens a session for kim, a user with no password, over SSH by key.
func (x *totpBox) keyOnly(source string) commit.Actor {
	x.t.Helper()
	return x.loginAs("kim", login.SessionRecord{User: "kim", Channel: login.ChannelSSH, From: source, Method: "publickey"},
		commit.SessionOptions{Via: "ssh", Source: source, Auth: "publickey"})
}

func (x *totpBox) codeFailures(user string) int {
	x.t.Helper()
	st, err := login.ReadState(x.Dir + "/login")
	if err != nil {
		x.t.Fatal(err)
	}
	n := 0
	for k, ts := range st.Failures {
		if u, _ := login.SplitLockKey(k); u == user && strings.Contains(k, "second-factor:") {
			n += len(ts)
		}
	}
	return n
}

// A-2370: a user with no password who has a second factor gives a current code to set a first password,
// re-enrol, turn the factor off or make new recovery codes. Deny: no code, and a wrong one; the wrong one is
// counted as a failed login from the session's source and audited with no code in it. Controls: the right
// code is taken for each action, a key-only user with no second factor needs none, and a user who has a
// password is still asked for it (A-2260), not for a code. IPv4 and IPv6 sources.

// A-2370: a user with no password who has a second factor gives a current code to set a first password,
// re-enrol, turn the factor off or make new recovery codes. Deny: no code, and a wrong one; the wrong one is
// counted as a failed login from the session's source and audited with no code in it. Controls: the right
// code is taken for each action and clears the count, and a user with no second factor needs none (next
// test). IPv4 and IPv6 sources.
func TestKeyOnlyUserNeedsACurrentCode(t *testing.T) {
	for _, src := range []string{"192.0.2.20", "2001:db8:1::20"} {
		for _, name := range []string{"set-password", "enrol-totp", "disable-totp", "new-recovery-codes"} {
			t.Run(name+" from "+src, func(t *testing.T) {
				x := newTOTPBox(t)
				addUser(t, x.Box, x.Session("root"), "kim", "full", "", "2001:db8::/32", "192.0.2.0/24")
				k := x.keyOnly(src)
				ctx := context.Background()
				run := func(args map[string]any) (map[string]any, error) {
					if name == "set-password" {
						args["password"] = "Correct-Horse-9-Battery"
					}
					return x.Engine.RunAction(ctx, k, system.UserPath, "kim", name, args)
				}
				// Control: no second factor yet, so nothing to give: enrolling and confirming are taken as before.
				out, err := x.Engine.RunAction(ctx, k, system.UserPath, "kim", "enrol-totp", nil)
				if err != nil {
					t.Fatalf("control: a key-only user with no second factor enrolling: %v", err)
				}
				sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
				if err != nil {
					t.Fatal(err)
				}
				x.secret = sec
				if _, err := x.Engine.RunAction(ctx, k, system.UserPath, "kim", "confirm-totp", map[string]any{"code": x.code(0)}); err != nil {
					t.Fatalf("confirm-totp: %v", err)
				}
				x.Clock.Advance(40 * time.Second)
				if _, err := run(map[string]any{}); problemCodeOf(err) != "E-USER-9" || !strings.Contains(err.Error(), "with this: current-code") {
					t.Errorf("no code: %v", err)
				}
				if x.codeFailures("kim") != 0 {
					t.Errorf("a missing code was counted as a guess")
				}
				// A recovery code is not a current code: refused, and not counted as a guess either.
				if _, err := run(map[string]any{"current-code": "abcde-12345"}); problemCodeOf(err) != "E-USER-9" || x.codeFailures("kim") != 0 {
					t.Errorf("a recovery code: %v, %d counted", err, x.codeFailures("kim"))
				}
				if _, err := run(map[string]any{"current-code": "000000"}); problemCodeOf(err) != "E-USER-9" {
					t.Errorf("a wrong code: %v", err)
				}
				if x.codeFailures("kim") != 1 {
					t.Errorf("a wrong code was counted %d times, want 1", x.codeFailures("kim"))
				}
				failed := 0
				for _, e := range x.Audit() {
					if e.Result == "failed" && strings.Contains(e.Detail, "current code") {
						failed++
					}
					if strings.Contains(e.Detail, "000000") || strings.Contains(e.Detail, "Correct-Horse") {
						t.Errorf("audit entry %s holds a code or password", e.Event)
					}
				}
				if failed != 1 {
					t.Errorf("%d audited refusals of a current code, want 1", failed)
				}
				// Control: the right code is taken, and clears the count.
				x.Clock.Advance(40 * time.Second)
				if _, err := run(map[string]any{"current-code": x.code(0)}); err != nil {
					t.Fatalf("control: the right code: %v", err)
				}
				if x.codeFailures("kim") != 0 {
					t.Errorf("control: a right code left %d failures counted", x.codeFailures("kim"))
				}
			})
		}
	}
}

// A-2370: with no second factor enrolled, a key-only user changes their credentials with no code, as before:
// the control for the rule above, which would otherwise lock them out.
func TestKeyOnlyUserWithNoSecondFactorNeedsNoCode(t *testing.T) {
	for _, src := range []string{"192.0.2.20", "2001:db8:1::20"} {
		x := newTOTPBox(t)
		addUser(t, x.Box, x.Session("root"), "kim", "full", "", "2001:db8::/32", "192.0.2.0/24")
		k := x.keyOnly(src)
		for _, name := range []string{"new-recovery-codes", "disable-totp"} {
			// Neither has an enrolment to act on, so they say so, and do not ask for a code.
			if _, err := x.Engine.RunAction(context.Background(), k, system.UserPath, "kim", name, nil); problemCodeOf(err) == "E-USER-9" {
				t.Errorf("%s from %s asked for a code with no second factor: %v", name, src, err)
			}
		}
		if _, err := x.Engine.RunAction(context.Background(), k, system.UserPath, "kim", "set-password", map[string]any{"password": "Correct-Horse-9-Battery"}); err != nil {
			t.Errorf("set-password from %s with no second factor: %v", src, err)
		}
	}
}

// A-2370: a user with a password is asked for the password and not a code, as A-2260 says. A wrong code on
// their account changes nothing about that.
func TestPasswordUserIsStillAskedForThePassword(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	a := x.login("192.0.2.9", "publickey")
	x.Clock.Advance(40 * time.Second)
	if _, err := x.Engine.RunAction(context.Background(), a, system.UserPath, "alice", "new-recovery-codes", map[string]any{"current-code": x.code(0)}); problemCodeOf(err) != "E-USER-8" {
		t.Errorf("a code in place of the password: %v", err)
	}
	if _, err := x.Engine.RunAction(context.Background(), a, system.UserPath, "alice", "new-recovery-codes", map[string]any{"current-password": passwordOf(x.Box, "alice")}); err != nil {
		t.Errorf("control: the password: %v", err)
	}
}
