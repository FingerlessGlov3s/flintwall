package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// T-USER-1: expire-password holds the user's next password login to set-password on their own row; the policy
// decides the new password; when it is set the hold ends, password-changed is read back, and the old
// password no longer works. Controls: a key login is not held, another user is not held, and a password
// that breaks the policy leaves the hold in place.
func TestMustChangePassword(t *testing.T) {
	recs := map[int]login.SessionRecord{}
	b := testbox.New(t, func(o *commit.Options) {
		o.FindLogin = func(pid int, user string) (login.SessionRecord, bool) { r, ok := recs[pid]; return r, ok }
	})
	b.Options.LoginDir = b.Dir + "/login" // the current password is checked against the login cache (A-2260)
	b.Restart()
	root := b.Session("root")
	old := newPassword(t)
	oid := addUser(t, b, root, "olga", "full", old, "192.0.2.0/24", "2001:db8::/32")
	pid := addUser(t, b, root, "pat", "full", newPassword(t), "192.0.2.0/24")

	if _, err := b.Engine.RunAction(context.Background(), root, system.UserPath, "olga", "expire-password", nil); err != nil {
		t.Fatal(err)
	}
	if r, _ := b.Engine.Running(); r == 0 {
		t.Fatal("no revision")
	}
	olga := b.Engine.ActorFor("olga", uidOf(t, b, "olga"))
	// A password login is held; a key login and another user are not (the controls).
	held, err := b.Engine.NewSessionWith(olga, commit.SessionOptions{Via: "ssh", Source: "2001:db8::10", Auth: login.MethodPassword})
	if err != nil {
		t.Fatal(err)
	}
	if !b.Engine.MustChangePassword(held.ID) {
		t.Fatal("a password login after expire-password isn't held")
	}
	recs[4242] = login.SessionRecord{User: "olga", Channel: login.ChannelSSH, From: "192.0.2.10", Method: login.MethodPublicKey}
	kolga := olga
	kolga.PID = 4242
	keyed, _ := b.Engine.NewSessionWith(kolga, commit.SessionOptions{Via: "ssh", Source: "192.0.2.10", Auth: login.MethodPublicKey})
	if b.Engine.MustChangePassword(keyed.ID) {
		t.Error("a key login was held")
	}
	pat := b.Engine.ActorFor("pat", uidOf(t, b, "pat"))
	other, _ := b.Engine.NewSessionWith(pat, commit.SessionOptions{Via: "ssh", Source: "192.0.2.11", Auth: login.MethodPassword})
	if b.Engine.MustChangePassword(other.ID) {
		t.Error("another user was held")
	}
	_ = pid
	st, _ := b.Engine.RowStatus(context.Background(), root, system.UserPath, oid)
	changedBefore, _ := st["password-changed"].(string)
	if changedBefore == "" {
		t.Error("password-changed is empty for a user whose password was set")
	}

	// A password that breaks the policy is refused, in words that don't quote it, and the hold stays.
	olga.Session = held.ID
	short := "Sh0rt!"
	_, err = b.Engine.RunAction(context.Background(), olga, system.UserPath, "olga", "set-password", map[string]any{"password": short, "current-password": old})
	if err == nil || strings.Contains(err.Error(), short) {
		t.Fatalf("a short password: %v", err)
	}
	if !b.Engine.MustChangePassword(held.ID) {
		t.Error("a refused password ended the hold")
	}
	// Someone else's, without user-admin and write, is refused.
	patA := pat
	patA.Perms = map[commit.Perm]bool{commit.PermRead: true}
	patA.Allow = func(string, string) bool { return false }
	if _, err := b.Engine.RunAction(context.Background(), patA, system.UserPath, "olga", "set-password", map[string]any{"password": "Another-Good-Pass-1"}); err == nil {
		t.Error("a user with no rights set another's password")
	}
	b.Clock.Advance(time_hour)
	fresh := "Correct-Horse-9-Battery"
	if _, err := b.Engine.RunAction(context.Background(), olga, system.UserPath, "olga", "set-password", map[string]any{"password": fresh, "current-password": old}); err != nil {
		t.Fatalf("a good password: %v", err)
	}
	if b.Engine.MustChangePassword(held.ID) {
		t.Error("the hold stays after the password is set")
	}
	_, cfg := b.Engine.Running()
	row, _ := cfg.Row(system.UserPath, oid)
	if row.Get("must-change-password").Bool() {
		t.Error("must-change-password is still set")
	}
	st, _ = b.Engine.RowStatus(context.Background(), root, system.UserPath, oid)
	if st["password-changed"] == changedBefore {
		t.Errorf("password-changed didn't move: %v", st["password-changed"])
	}
	// The login cache takes the new password and refuses the old.
	cache, err := login.Open(b.Dir+"/login", true)
	if err != nil {
		t.Fatal(err)
	}
	req := func(pw string) login.Request {
		return login.Request{User: "olga", Password: []byte(pw), Source: "2001:db8::10", Channel: "ssh", Now: b.Clock.Now()}
	}
	if err := cache.CheckPassword(req(fresh)); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if err := cache.CheckPassword(req(old)); err == nil {
		t.Error("the old password still works")
	}
	// A new login is not held.
	again, _ := b.Engine.NewSessionWith(olga, commit.SessionOptions{Via: "ssh", Source: "2001:db8::10", Auth: login.MethodPassword})
	if b.Engine.MustChangePassword(again.ID) {
		t.Error("a login after the change is held")
	}
	// expire-password is for user-admin: write on the path is not enough.
	writer := pat
	writer.Perms = map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}
	if _, err := b.Engine.RunAction(context.Background(), writer, system.UserPath, "olga", "expire-password", nil); err == nil {
		t.Error("a user with write but not user-admin expired another's password")
	}
	// expire-password is for user-admin.
	if _, err := b.Engine.RunAction(context.Background(), patA, system.UserPath, "olga", "expire-password", nil); err == nil {
		t.Error("a user with no rights expired another's password")
	}
}

const time_hour = 3600 * 1e9
