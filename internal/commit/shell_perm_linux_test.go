//go:build linux

package commit_test

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// SECUSER-10: a commit that takes shell from a user ends the shells that user has open, with an audit
// entry for each, and leaves another user's shell alone. Controls: a commit that changes something else
// leaves both shells open, and root's shell is never ended.
func TestCommitEndsShellsOfUsersWhoLoseShell(t *testing.T) {
	b := shellBox(t, "/bin/sh")
	root := b.Session("root")
	// Two groups with shell, each with a user, and a third user in a group that keeps it.
	var gids = map[string]string{}
	for _, n := range []string{"shellers", "keepers"} {
		c := b.Candidate(root)
		gids[n] = b.Add(root, c, system.GroupPath, F{"name": n, "path-rules": strs("/test/link:read,write"), "permissions": strs("shell", "commit")})
		b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-GROUP-2"} })
	}
	addUser(t, b, root, "carol", "shellers", "", "192.0.2.0/24")
	addUser(t, b, root, "dave", "keepers", "", "192.0.2.0/24")
	open := func(user string) (commit.Actor, *commit.ShellSession) {
		t.Helper()
		a := b.Engine.ActorForSession(user)
		s, err := b.Engine.NewSession(a)
		if err != nil {
			t.Fatal(err)
		}
		a.Session = s.ID
		sh, err := b.Engine.OpenShell(a, 24, 80, "vt100")
		if err != nil {
			t.Fatalf("%s's shell: %v", user, err)
		}
		return a, sh
	}
	_, shRoot := open2(t, b)
	_, shCarol := open("carol")
	_, shDave := open("dave")
	alive := func(sh *commit.ShellSession) bool {
		select {
		case <-sh.Proc.Done():
			return false
		case <-time.After(1500 * time.Millisecond):
			return true
		}
	}
	// A commit that changes nothing about shell: all three stay.
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "carol", F{"allowed-address": strs("198.51.100.0/24")})
	b.MustApply(root, c)
	if !alive(shCarol) || !alive(shDave) || !alive(shRoot) {
		t.Fatal("a commit that left shell alone ended a shell")
	}
	// Carol's group loses shell.
	c = b.Candidate(root)
	b.Set(root, c, "/system/user/group", gids["shellers"], F{"permissions": strs("commit")})
	b.MustApply(root, c)
	select {
	case <-shCarol.Proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("carol's shell is still open after her group lost shell")
	}
	if !alive(shDave) || !alive(shRoot) {
		t.Error("another user's shell, or root's, was ended")
	}
	found := false
	for _, e := range entriesOf(auditEntries(t, b), "session.kill") {
		if strings.Contains(e.Detail, "carol shell session") && strings.Contains(e.Detail, "no longer holds") {
			found = true
		}
		if strings.Contains(e.Detail, "dave") {
			t.Errorf("dave's shell is on a kill entry: %s", e.Detail)
		}
	}
	if !found {
		t.Error("no audit entry for carol's shell")
	}
	// Dave moves to a group with no shell: his is ended too, by the user's group changing.
	c = b.Candidate(root)
	b.Set(root, c, system.UserPath, "dave", F{"group": "read"})
	b.MustApply(root, c)
	select {
	case <-shDave.Proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("dave's shell is still open after he left the group")
	}
	if !alive(shRoot) {
		t.Error("root's shell was ended")
	}
}

func open2(t *testing.T, b *testbox.Box) (commit.Actor, *commit.ShellSession) {
	t.Helper()
	a := b.Session("root")
	sh, err := b.Engine.OpenShell(a, 24, 80, "vt100")
	if err != nil {
		t.Fatal(err)
	}
	return a, sh
}
