package commit_test

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The recovery key can take the master key off the box with the disk, so making or using one
// needs backup-secrets as well as commit (A-500), with an administrator as the control.
func TestMasterKeyActionsNeedBackupSecrets(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	perm := func(err error) bool {
		var ce *commit.Error
		return errors.As(err, &ce) && len(ce.Problems) > 0 && ce.Problems[0].Code == "E-PERM"
	}
	committer := commit.Actor{User: "carol", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	for _, act := range []struct {
		name string
		args map[string]any
	}{{"new-recovery-key", nil}, {"recover", map[string]any{"recovery-key": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"}}} {
		if _, err := e.RunAction(ctx, committer, system.MasterKeyPath, "", act.name, act.args); !perm(err) {
			t.Errorf("%s by a user with commit and no backup-secrets: %v", act.name, err)
		}
		if _, err := e.RunAction(ctx, testbox.Admin("root"), system.MasterKeyPath, "", act.name, act.args); err == nil || perm(err) {
			t.Errorf("%s by an administrator should reach the subsystem, which this test has none of: %v", act.name, err)
		}
	}
}
