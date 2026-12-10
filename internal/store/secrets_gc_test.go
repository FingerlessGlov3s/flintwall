package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// One secret file that can't be read doesn't stop the collection of the others. It is left
// in place, and the error names it. The control is the kept secret, which is untouched.
func TestCollectGarbageSkipsAnUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, err := OpenSecrets(dir, KeyFile{Path: filepath.Join(t.TempDir(), "master.key")}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for i := 0; i < 40; i++ {
		ref, err := s.Put([]byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	bad, kept := refs[0], refs[1]
	if err := os.WriteFile(filepath.Join(dir, strings.TrimPrefix(bad, schema.SecretRefPrefix)+".json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(48 * time.Hour)
	removed, err := s.CollectGarbage(map[string]bool{kept: true}, time.Hour)
	if err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(bad, schema.SecretRefPrefix)) {
		t.Errorf("the error should name the unreadable file: %v", err)
	}
	if len(removed) != 38 {
		t.Errorf("removed %d, want the 38 that were neither kept nor unreadable", len(removed))
	}
	if !s.Has(kept) || !s.Has(bad) {
		t.Error("a kept or unreadable secret was dropped from the store")
	}
	if _, statErr := os.Stat(filepath.Join(dir, strings.TrimPrefix(bad, schema.SecretRefPrefix)+".json")); statErr != nil {
		t.Error("the unreadable file was removed: it is left for someone to look at")
	}
}
