package main

import (
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/store"
)

func secretFiles(t *testing.T, root string) {
	t.Helper()
	for _, d := range commit.SecretStores(root) {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "abc.json"), []byte(`{"id":"abc"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// --init-master-key on a box with no key and secrets on disk starts the key over and moves the secrets it
// can't open to given-up, beside the stores (MASTERKEY-GIVEUP-1, A-1743): nothing is lost, and the stores
// hold no secret, so the key is no longer taken for one that lost them. Controls: with a key already there
// nothing moves, and with no secrets there is nothing to give up.
func TestInitMasterKeyGivesUpTheSecretsItCannotOpen(t *testing.T) {
	root := t.TempDir()
	secretFiles(t, root)
	k := &keyOptions{file: filepath.Join(root, "keys", "master.key"), tpm: "none", simulator: new(string)}
	if err := k.initKey(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(k.file); err != nil {
		t.Fatalf("no new key: %v", err)
	}
	if held := store.HoldsSecrets(commit.SecretStores(root)...); held != "" {
		t.Errorf("%s still holds secrets", held)
	}
	n := 0
	err := filepath.WalkDir(filepath.Join(root, store.GivenUpDir), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(p) == "abc.json" {
			n++
		}
		return err
	})
	if err != nil || n != len(commit.SecretStores(root)) {
		t.Errorf("%d secrets kept in given-up, %v", n, err)
	}

	// Control: a key is there, so a second run moves nothing and the new secrets stay.
	secretFiles(t, root)
	if err := k.initKey(root); err != nil {
		t.Fatal(err)
	}
	if held := store.HoldsSecrets(commit.SecretStores(root)...); held == "" {
		t.Error("secrets were moved though the key was there to open them")
	}

	// Control: no secrets, no given-up directory.
	root2 := t.TempDir()
	k2 := &keyOptions{file: filepath.Join(root2, "keys", "master.key"), tpm: "none", simulator: new(string)}
	if err := k2.initKey(root2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root2, store.GivenUpDir)); err == nil {
		t.Error("a given-up directory with nothing given up")
	}
}
