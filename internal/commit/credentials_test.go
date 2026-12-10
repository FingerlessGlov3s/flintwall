package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A rollback that brings back or takes away users, keys or password hashes is listed and needs W-USER-2
// acknowledged. Controls: a rollback that touches no credential needs nothing, and acknowledging does it.
func TestRollbackOverCredentialsNeedsAnAcknowledgement(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	rev0, _ := b.Engine.Running()
	addUser(t, b, root, "olga", "full", newPassword(t), "192.0.2.0/24")
	// Unrelated change, then roll back over it: no credential changes.
	c := b.Candidate(root)
	b.Add(root, c, fake.Link.Path, F{"name": "lan1"})
	b.MustApply(root, c)
	revUser, _ := b.Engine.Running()
	rep, err := b.Engine.Rollback(context.Background(), root, revUser-1, "undo link", nil, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("a rollback over no credential: %v %+v", err, rep)
	}
	// Now back over the user: dry run shows it, a real one without the acknowledgement stops.
	dry, err := b.Engine.Rollback(context.Background(), root, rev0, "", nil, true)
	if err != nil || !hasProblem(dry, "W-USER-2") {
		t.Fatalf("dry run: %v %+v", err, dry)
	}
	var msg string
	for _, p := range dry.Problems {
		if p.Code == "W-USER-2" {
			msg = p.Message
		}
	}
	if !strings.Contains(msg, "olga") || !strings.Contains(msg, "removed") {
		t.Errorf("the warning doesn't name the user: %s", msg)
	}
	rep, err = b.Engine.Rollback(context.Background(), root, rev0, "", nil, false)
	if err != nil || rep.Status != commit.StatusNeedsAck {
		t.Fatalf("without the acknowledgement: %v %s", err, rep.Status)
	}
	if _, cfg := b.Engine.Running(); len(cfg.Rows(system.UserPath)) != 1 {
		t.Fatal("the user went before the rollback was acknowledged")
	}
	rep, err = b.Engine.Rollback(context.Background(), root, rev0, "", []string{"W-USER-2"}, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("acknowledged: %v %+v", err, rep)
	}
	if _, cfg := b.Engine.Running(); len(cfg.Rows(system.UserPath)) != 0 {
		t.Error("the user is still there")
	}
}

// A-3993: a rollback that takes totp-required off a group, gives it a login channel or the shell
// permission back, or brings back a CA key on the SSH service, says so in W-USER-2 and needs it acknowledged.
// Control: a rollback over a group's comment-free unrelated change (its path rules' read on a test path) needs
// nothing.
func TestRollbackOverAGroupsLoginNeedsAnAcknowledgement(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	c := b.Candidate(root)
	gid := b.Add(root, c, system.GroupPath, F{"name": "ops", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit", "shell"), "login-channels": strs("ssh", "console")})
	b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1", "W-GROUP-2"} })
	before, _ := b.Engine.Running()
	c = b.Candidate(root)
	b.Set(root, c, system.GroupPath, gid, F{"permissions": strs("commit"), "login-channels": strs("console"), "totp-required": true})
	b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1"} })
	dry, err := b.Engine.Rollback(context.Background(), root, before, "", nil, true)
	if err != nil || !hasProblem(dry, "W-USER-2") {
		t.Fatalf("dry run back over the group: %v %+v", err, dry)
	}
	for _, p := range dry.Problems {
		if p.Code == "W-USER-2" {
			for _, w := range []string{"group ops", "login-channels", "totp-required", "permissions"} {
				if !strings.Contains(p.Message, w) {
					t.Errorf("the warning doesn't say %q: %s", w, p.Message)
				}
			}
		}
	}
	if rep, _ := b.Engine.Rollback(context.Background(), root, before, "", nil, false); rep.Status != commit.StatusNeedsAck {
		t.Errorf("without the acknowledgement: %s", rep.Status)
	}
	// Control.
	mid, _ := b.Engine.Running()
	c = b.Candidate(root)
	b.Set(root, c, system.GroupPath, gid, F{"path-rules": strs("/test/link:read,write", "/test/tunnel:read")})
	b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1", "W-GROUP-2"} })
	dry, err = b.Engine.Rollback(context.Background(), root, mid, "", nil, true)
	if err != nil || hasProblem(dry, "W-USER-2") {
		t.Errorf("control: a rollback over a path rule alone: %v %+v", err, dry)
	}
}
