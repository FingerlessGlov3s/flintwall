package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// With the key file gone and secrets on disk, as when the key's dataset didn't mount, no
// new key is made: the store opens locked, and the real key is found again once the dataset is
// there. With no secrets it is a new box, and the key is made (the control).
func TestKeyFileMakesNoKeyOverExistingSecrets(t *testing.T) {
	root := t.TempDir()
	secrets := filepath.Join(root, "secrets")
	keyPath := filepath.Join(root, "keys", "master.key")
	kf := KeyFile{Path: keyPath, Stores: []string{secrets, filepath.Join(root, "no-such-store")}}

	// Control: a store with nothing in it is a new box.
	s, err := OpenSecrets(secrets, kf, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.Put([]byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("a new box made no key: %v", err)
	}
	real, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// The key's dataset fails to mount: the file is not there, the secret is.
	if err := os.Rename(keyPath, keyPath+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := kf.Key(); !errors.Is(err, ErrKeyLocked) {
		t.Fatalf("a missing key over secrets: %v, want ErrKeyLocked", err)
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("a key was made over existing secrets")
	}
	s, err = OpenSecrets(secrets, kf, time.Now)
	if err != nil {
		t.Fatalf("the store should open locked: %v", err)
	}
	if _, err := s.Get(ref); !errors.Is(err, ErrKeyLocked) {
		t.Errorf("a read while locked: %v", err)
	}
	// The dataset comes back, and the same store reads the secret again.
	if err := os.Rename(keyPath+".away", keyPath); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ref)
	if err != nil || string(got) != "hunter2" {
		t.Errorf("after the key returned: %q, %v", got, err)
	}
	if now, _ := os.ReadFile(keyPath); string(now) != string(real) {
		t.Error("the key changed")
	}
}
