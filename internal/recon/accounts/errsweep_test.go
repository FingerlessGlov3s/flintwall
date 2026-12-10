package accounts

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// The keys an import is given are checked before any is staged: a line that isn't a key, or none at
// all, is a refusal that names keys. A good key is not refused, with the staging seen to happen.
func TestImportKeysRefusals(t *testing.T) {
	s := &Subsystem{}
	var staged []map[string]any
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Stage: func(_, _ string, f map[string]any) error {
		staged = append(staged, f)
		return nil
	}})
	arg := func(name string, err error) {
		t.Helper()
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != "keys" || ae.Code != "E-USER-11" {
			t.Errorf("%s: %#v", name, err)
		}
	}
	_, err := s.importKeys(ctx, map[string]any{"user": "alice", "candidate": "c1", "keys": []any{"not a key"}})
	arg("a line that isn't a key", err)
	_, err = s.importKeys(ctx, map[string]any{"user": "alice", "candidate": "c1", "keys": []any{"# only a comment", ""}})
	arg("no keys", err)
	if len(staged) != 0 {
		t.Fatalf("something was staged by a refused import: %v", staged)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@example"
	if _, err := s.importKeys(ctx, map[string]any{"user": "alice", "candidate": "c1", "keys": []any{key}}); err != nil || len(staged) != 1 {
		t.Errorf("control: %v %v", err, staged)
	}

	// Unlock with no row says the user is missing.
	_, err = s.Action(context.Background(), "/system/user", "unlock", nil, "", nil)
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "selector" {
		t.Errorf("unlock with no user: %#v", err)
	}
}
