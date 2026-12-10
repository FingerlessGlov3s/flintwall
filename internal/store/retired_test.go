package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The retired set survives a restart, keeps its first reason, is dropped only when the secret itself is
// collected, and a damaged file counts everything as retired (fail closed). Controls: an unretired
// reference is not retired, and a reference kept by history stays retired.
func TestRetiredSetPersistsAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key := KeyFile{Path: filepath.Join(t.TempDir(), "master.key")}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, err := OpenSecrets(dir, key, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	old, _ := s.Put([]byte("old"))
	live, _ := s.Put([]byte("live"))
	if err := s.Retire(old, RetiredRotated); err != nil {
		t.Fatal(err)
	}
	if err := s.Retire(old, RetiredRevoked); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenSecrets(dir, key, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if s2.RetiredReason(old) != RetiredRotated || s2.RetiredReason(live) != "" {
		t.Errorf("after a restart: %q %q", s2.RetiredReason(old), s2.RetiredReason(live))
	}
	// Kept by a retained revision: still retired. Collected: gone from the set too.
	clock = clock.Add(48 * time.Hour)
	if _, err := s2.CollectGarbage(map[string]bool{old: true, live: true}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if s2.RetiredReason(old) != RetiredRotated {
		t.Error("a reference kept by history was dropped from the retired set")
	}
	if _, err := s2.CollectGarbage(map[string]bool{live: true}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if s2.RetiredReason(old) != "" {
		t.Error("a collected secret stays in the retired set")
	}
	// A damaged file retires everything, read by a store that opens it (the set is kept in memory
	// once read, A-2937, so it is at a start that a damaged file is found).
	if err := os.WriteFile(filepath.Join(dir, retiredFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := OpenSecrets(dir, key, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if s3.RetiredReason(live) == "" {
		t.Error("an unreadable retired set let a secret through")
	}
}

// A-2937: a token request's retired check doesn't read and parse the file each time; the
// set is kept in memory, and every change is written through, so what is kept is what is on disk.
// Expected answers are the set's own rule (retired once, first reason kept); the cost is counted in
// allocations, which grew with the set before (over a thousand at a thousand entries) and are none
// now. Controls: a second store opened on the same files reads the same answers from disk.
func TestRetiredSetIsKeptInMemory(t *testing.T) {
	dir := t.TempDir()
	key := KeyFile{Path: filepath.Join(t.TempDir(), "master.key")}
	s, err := OpenSecrets(dir, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for i := 0; i < 300; i++ {
		ref, err := s.Put([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	for _, ref := range refs[:200] {
		if err := s.Retire(ref, RetiredRevoked); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MergeRetired(map[string]string{refs[0]: RetiredRotated, refs[250]: RetiredRotated}); err != nil {
		t.Fatal(err)
	}
	if a := testing.AllocsPerRun(50, func() { s.RetiredReason(refs[1]) }); a > 0 {
		t.Errorf("a retired check allocates %.0f times with 201 entries: it reads the file", a)
	}
	other, err := OpenSecrets(dir, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []*Secrets{s, other} {
		if st.RetiredReason(refs[0]) != RetiredRevoked || st.RetiredReason(refs[250]) != RetiredRotated ||
			st.RetiredReason(refs[199]) != RetiredRevoked || st.RetiredReason(refs[299]) != "" {
			t.Errorf("answers: %q %q %q %q", st.RetiredReason(refs[0]), st.RetiredReason(refs[250]), st.RetiredReason(refs[199]), st.RetiredReason(refs[299]))
		}
	}
	// A write that fails leaves nothing kept, so the next ask reads the disk again: here the file's
	// place is taken by a directory, which reads as damaged, so everything is retired (fail closed).
	if err := os.Remove(filepath.Join(dir, retiredFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, retiredFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Retire(refs[299], RetiredRevoked); err == nil {
		t.Fatal("control: the write should fail with a directory in the file's place")
	}
	if s.RetiredReason(refs[298]) == "" {
		t.Error("after a failed write, the kept set was still used, though the disk can't be read")
	}
}
