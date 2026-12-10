package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// session runs CLI lines as one SSH session of a user, so staged edits and the commit share a candidate.
func (l *lab) session(user, from, auth string, lines ...string) sshResult {
	l.t.Helper()
	return l.ssh(user, from, auth, "", strings.Join(lines, "\n")+"\n")
}

// A-2921, A-3159 on a real box with real sshd, over IPv4 and IPv6, as alice in the full
// group (the group comparison does not catch her). Deny: renaming her own row with a new password, and
// removing it and adding one of the same name with a new password, are refused whatever the channel, and the
// old password still logs in while the new one does not (the positive control for each refusal). Control: an
// edit of another field of her own row is taken. A rollback to before her own password change is taken
// (it used to be refused for ever), and leaves the password as it is: the new one logs in and the old one
// does not, while what is not a credential (the box's name) goes back.
func TestP6OwnRowAndRollback(t *testing.T) {
	l := newLab(t)
	l.setup()
	key := "key:" + l.key
	loginOK := func(from, pw string) bool {
		r := l.ssh("alice", from, pw, "/system/identity get name", "")
		return r.code == 0
	}
	allowed := "allowed-address=192.0.2.0/24,2001:db8:1::/48"
	for _, from := range []string{cli4, cli6} {
		t.Run(from, func(t *testing.T) {
			newPW := password()
			refused := func(what string, r sshResult) {
				t.Helper()
				if !strings.Contains(r.out+r.stderr, "set-password") {
					t.Errorf("%s: not refused for the own-credential rule: %d %q %q", what, r.code, r.out, r.stderr)
				}
				if !loginOK(from, l.pw["alice"]) {
					t.Errorf("%s: the old password no longer logs in", what)
				}
				if loginOK(from, newPW) {
					t.Errorf("%s: the new password logs in", what)
				}
			}
			refused("rename and password", l.session("alice", from, key,
				"/system/user set alice name=alice2 password="+newPW, "/commit confirm=5m message=rename", "/discard"))
			refused("remove and add", l.session("alice", from, key,
				"/system/user/ssh-key remove where user=alice", "/system/user remove where name=alice", "/system/user add name=alice group=full "+allowed+" password="+newPW,
				"/commit confirm=5m message=readd", "/discard"))
			// Control: another field of her own row is taken.
			if r := l.session("alice", from, key, "/system/user set alice comment=lab-"+from, "/commit message=comment"); r.code != 0 {
				t.Errorf("control: a comment on her own row: %d %q %q", r.code, r.out, r.stderr)
			}
			if out := l.rootOK("/system/user print"); !strings.Contains(out, "lab-"+from) {
				t.Errorf("control: the comment was not stored: %s", out)
			}
		})
	}

	// The rollback across her own password change.
	revBefore := l.rev()
	newPW := password()
	if r := l.session("alice", cli6, key, "/system/user action set-password alice password="+newPW+" current-password="+l.pw["alice"]); r.code != 0 {
		t.Fatalf("set-password: %d %q %q", r.code, r.out, r.stderr)
	}
	oldPW := l.pw["alice"]
	l.pw["alice"] = newPW
	l.rootOK("/system/identity set name=changed-after", "/commit message=after")
	if l.field("/system/identity", "name") != "changed-after" {
		t.Fatal("setup: the identity did not change")
	}
	// What the rollback says it keeps: root's dry run, which has no own-credential rule of its own.
	code, body := l.rootAPI("POST", "/rest/rollback", map[string]any{"to": revBefore, "dry-run": true, "acknowledge": []string{"W-USER-2"}})
	if code != 200 || !strings.Contains(string(body), "password of alice") || !strings.Contains(string(body), "N-USER-1") {
		t.Errorf("the dry run does not say it keeps alice's password: %d %s", code, body)
	}
	for _, from := range []string{cli6, cli4} {
		// from the second family, change the name again so there is something to roll back
		if from == cli4 {
			l.rootOK("/system/identity set name=changed-again", "/commit message=again")
		}
		r := l.session("alice", from, key, fmt.Sprintf("/rollback to=%d", revBefore))
		if r.code != 0 {
			t.Errorf("rollback from %s across her own password change: %d %q %q", from, r.code, r.out, r.stderr)
		}
		if got := l.field("/system/identity", "name"); got != "flintwall" {
			t.Errorf("control: the rollback did not happen (name %q)", got)
		}
		if !loginOK(from, newPW) {
			t.Errorf("after the rollback from %s the new password does not log in", from)
		}
		if loginOK(from, oldPW) {
			t.Errorf("after the rollback from %s the old password logs in again", from)
		}
	}
}

// rev is the running config's revision, as /rest/status says.
func (l *lab) rev() int {
	_, body := l.rootAPI("GET", "/rest/status", nil)
	var st struct {
		Running int `json:"running"`
	}
	json.Unmarshal(body, &st)
	return st.Running
}
