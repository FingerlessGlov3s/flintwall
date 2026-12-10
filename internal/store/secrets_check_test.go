package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// F-3: a store the key opens in part is not fine. One damaged file among many is found by the check,
// not by the commit that first needs it, and is named. Controls: an undamaged store passes, and the
// damaged file's neighbours are not named.
func TestCheckKeyTriesEverySecret(t *testing.T) {
	dir := t.TempDir()
	key := KeyFile{Path: filepath.Join(t.TempDir(), "master.key")}
	s, err := OpenSecrets(dir, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for i := 0; i < 120; i++ {
		ref, err := s.Put([]byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	if err := s.CheckKey(); err != nil {
		t.Fatalf("control: an undamaged store fails the check: %v", err)
	}
	if bad := s.Unreadable(); len(bad) != 0 {
		t.Fatalf("control: an undamaged store has unreadable secrets: %v", bad)
	}
	if !s.Opens(mustKey(t, key)) {
		t.Fatal("control: the right key doesn't open an undamaged store")
	}
	victim := refs[77]
	path := filepath.Join(dir, strings.TrimPrefix(victim, schema.SecretRefPrefix)+".json")
	if err := os.WriteFile(path, []byte(`{"id":"x","nonce":"AAAA","ciphertext":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Run it several times: the old check looked at one secret picked by map order.
	for i := 0; i < 5; i++ {
		err := s.CheckKey()
		if err == nil || !strings.Contains(err.Error(), "1 of the 120") {
			t.Fatalf("a store with one damaged secret passed the check: %v", err)
		}
		if s.Opens(mustKey(t, key)) {
			t.Fatal("Opens said the key opens a store with a damaged secret")
		}
	}
	bad := s.Unreadable()
	if len(bad) != 1 || bad[0] != victim {
		t.Errorf("Unreadable = %v, want only %s", bad, victim)
	}
}

func mustKey(t *testing.T, k KeyFile) []byte {
	t.Helper()
	b, err := k.Key()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
