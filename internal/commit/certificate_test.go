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

// A certificate's key leaves the box only for a user with backup-secrets (A-474): export with a
// passphrase is refused for a reader before anything runs, while export without one, the
// certificate alone, isn't, and an administrator with a passphrase isn't either.
func TestCertificateKeyExportNeedsBackupSecrets(t *testing.T) {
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
	reader := commit.Actor{User: "bob", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if _, err := e.RunAction(ctx, reader, system.CertPath, "", "export", map[string]any{"passphrase": "x-y-z"}); !perm(err) {
		t.Errorf("a reader exporting the key: %v", err)
	}
	if _, err := e.RunAction(ctx, reader, system.CertPath, "", "export", nil); err == nil || perm(err) {
		t.Errorf("a reader exporting the certificate alone should reach the subsystem, which this test has none of: %v", err)
	}
	if _, err := e.RunAction(ctx, testbox.Admin("root"), system.CertPath, "", "export", map[string]any{"passphrase": "x-y-z"}); err == nil || perm(err) {
		t.Errorf("an administrator exporting the key should reach the subsystem: %v", err)
	}
}

// The key export asks for backup-secrets for any passphrase argument that is given, whatever it says (A-3921).
// The words a switch reads as off (no, off, 0, false, in any case, padded) are a passphrase here: the action
// exports the key under any non-empty one. Each is refused to a person, a token and a web session holding
// read alone; the same call is let through with backup-secrets (the control), and so is the export of the
// certificate with no passphrase. Verify's deep is a real switch and stays one.
func TestCertificateKeyExportPassphraseWordsNeedBackupSecrets(t *testing.T) {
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
	read := map[commit.Perm]bool{commit.PermRead: true}
	withSecrets := map[commit.Perm]bool{commit.PermRead: true, commit.PermSecrets: true}
	actors := []struct {
		name string
		a    func(p map[commit.Perm]bool) commit.Actor
	}{
		{"person", func(p map[commit.Perm]bool) commit.Actor {
			return commit.Actor{User: "bob", Via: "ssh", Source: "192.0.2.10", Perms: p}
		}},
		{"person over IPv6", func(p map[commit.Perm]bool) commit.Actor {
			return commit.Actor{User: "bob", Via: "ssh", Source: "2001:db8::10", Perms: p}
		}},
		{"token", func(p map[commit.Perm]bool) commit.Actor {
			return commit.Actor{User: "bob", Via: "api", Token: "t1", Perms: p}
		}},
		{"web session", func(p map[commit.Perm]bool) commit.Actor {
			return commit.Actor{User: "bob", Via: "web", Source: "198.51.100.7", Perms: p}
		}},
	}
	for _, who := range actors {
		for _, pass := range []string{"no", "off", "0", "false", "NO", " off ", "False", "x-y-z"} {
			args := map[string]any{"passphrase": pass}
			if _, err := e.RunAction(ctx, who.a(read), system.CertPath, "", "export", args); !perm(err) {
				t.Errorf("%s with read alone, passphrase %q: not refused for backup-secrets: %v", who.name, pass, err)
			}
			// The control: the same call with backup-secrets passes the permission check, and reaches the subsystem.
			if _, err := e.RunAction(ctx, who.a(withSecrets), system.CertPath, "", "export", args); err == nil || perm(err) {
				t.Errorf("%s with backup-secrets, passphrase %q: should reach the subsystem: %v", who.name, pass, err)
			}
		}
		// No passphrase: the certificate alone, which a reader may take.
		if _, err := e.RunAction(ctx, who.a(read), system.CertPath, "", "export", nil); err == nil || perm(err) {
			t.Errorf("%s exporting the certificate alone should reach the subsystem: %v", who.name, err)
		}
	}
}
