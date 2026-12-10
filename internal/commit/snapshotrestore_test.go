package commit_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

func runningTree(t *testing.T, b *testbox.Box) []byte {
	t.Helper()
	_, cfg := b.Engine.Running()
	tree, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// A config snapshot's tree is staged in a candidate and applied by nothing: the running config is
// unchanged until the candidate is committed, and then it is the snapshot's. The control is that the
// box really had moved on from the snapshot before the restore.
func TestRestoreConfigSnapshotStagesAndCommits(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	old := runningTree(t, b)
	c := b.Candidate(a)
	b.Add(a, c, fake.Route.Path, testbox.F{"dst": "2001:db8:2::/48", "via": "tun0"})
	b.MustApply(a, c)
	moved := runningTree(t, b)
	if string(moved) == string(old) {
		t.Fatal("the box didn't change, so the restore proves nothing")
	}

	out, err := b.Engine.RestoreConfigSnapshot(a, "", "daily-1", old, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(runningTree(t, b)) != string(moved) {
		t.Fatal("staging changed the running config")
	}
	ci := out["candidate"].(commit.CandidateInfo)
	d, err := b.Engine.Diff(a, ci.ID)
	if err != nil || len(d.Rows) == 0 {
		t.Fatalf("the candidate has no diff against the running config: %v, %v", d, err)
	}
	b.MustApply(a, ci.ID)
	if string(runningTree(t, b)) != string(old) {
		t.Errorf("after the commit the running config is not the snapshot's:\n%s\nwant\n%s", runningTree(t, b), old)
	}
	if !b.HasAudit("snapshot.restore") {
		t.Error("the restore isn't in the audit log")
	}
}

// A snapshot from a newer schema is refused (E-SNAP-4), and nothing is staged. The control is the
// same tree at this build's version.
func TestRestoreConfigSnapshotRefusesANewerSchema(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	tree := runningTree(t, b)
	newer := strings.Replace(string(tree), fmt.Sprintf(`"schema-version":%d`, schema.Version), `"schema-version":99`, 1)
	if newer == string(tree) {
		t.Fatalf("the tree has no schema-version to change: %s", tree)
	}
	// The message is this code's own, not the decoder's.
	if _, err := b.Engine.RestoreConfigSnapshot(a, "", "x", []byte(newer), ""); problemCode(err) != "E-SNAP-4" || !strings.Contains(err.Error(), "update the box first") {
		t.Errorf("a newer schema: %v", err)
	}
	if _, err := b.Engine.RestoreConfigSnapshot(a, "", "x", tree, ""); err != nil {
		t.Errorf("control, this version: %v", err)
	}
}

// A secret the store no longer holds refuses the restore (E-SNAP-5), naming where. The control is the
// same tree with the reference the store has.
func TestRestoreConfigSnapshotRefusesAGoneSecret(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", testbox.F{"peer-key": "a key value 2001:db8::1"})
	b.MustApply(a, c)
	tree := runningTree(t, b)
	_, cfg := b.Engine.Running()
	var ref string
	for _, r := range cfg.Rows(fake.Tunnel.Path) {
		ref = r.Get("peer-key").Str()
	}
	if ref == "" || !strings.Contains(string(tree), ref) {
		t.Fatalf("no secret reference in the tree: %q", ref)
	}
	gone := strings.Replace(string(tree), ref, schema.SecretRefPrefix+schema.NewID(), 1)
	if gone == string(tree) {
		t.Fatal("could not change the reference")
	}
	_, err := b.Engine.RestoreConfigSnapshot(a, "", "x", []byte(gone), "")
	if problemCode(err) != "E-SNAP-5" {
		t.Errorf("a gone secret: %v", err)
	}
	if _, err := b.Engine.RestoreConfigSnapshot(a, "", "x", tree, ""); err != nil {
		t.Errorf("control, the secret is there: %v", err)
	}
}

// A restore that changes users needs ack=auth (W-SNAP-1), and is a warning, not an error. The control
// is the same restore with the acknowledgement, and one that changes no user without it.
func TestRestoreConfigSnapshotNeedsAckForAuthChanges(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	b.Base(root)
	before := runningTree(t, b)
	addUser(t, b, root, "alice", "full", newPassword(t), "192.0.2.0/24")

	// Back to before alice: removes a user.
	_, err := b.Engine.RestoreConfigSnapshot(root, "", "x", before, "")
	if problemCode(err) != "W-SNAP-1" {
		t.Fatalf("removing a user without ack: %v", err)
	}
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Problems[0].Severity != schema.SevWarning {
		t.Errorf("W-SNAP-1 should be a warning: %v", err)
	}
	if _, err := b.Engine.RestoreConfigSnapshot(root, "", "x", before, "auth"); err != nil {
		t.Errorf("with ack=auth: %v", err)
	}
	// Control: the running tree changes no user.
	if _, err := b.Engine.RestoreConfigSnapshot(root, "", "x", runningTree(t, b), ""); err != nil {
		t.Errorf("no user changes, no ack: %v", err)
	}
}

// Writing is needed: a read-only user cannot stage a restore.
func TestRestoreConfigSnapshotNeedsWrite(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	lowly := commit.Actor{User: "bob", Via: "ssh", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	before := len(b.Engine.Candidates(a))
	if _, err := b.Engine.RestoreConfigSnapshot(lowly, "", "x", runningTree(t, b), ""); problemCode(err) != "E-PERM" {
		t.Errorf("read-only: %v", err)
	}
	if len(b.Engine.Candidates(a)) != before {
		t.Error("a refused restore left a candidate behind")
	}
}
