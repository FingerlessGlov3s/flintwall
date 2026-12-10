package box

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sumOf(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// A file fetched for an index entry is the file the entry names, in bytes and in what its signed
// manifest says (A-1395). Each refusal has the matching file beside it.
func TestInstallIsBoundToTheIndexEntry(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 5)
	good := &Expect{SHA256: sumOf(t, path), Version: "1.1.0", Channel: "testing"}

	// Control: the entry the file matches.
	if _, f, err := r.u.VerifyExpect(path, good); err != nil {
		t.Fatalf("the matching file was refused: %v", err)
	} else {
		f.Close()
	}
	// No expectation at all is a file put there by hand, checked by its signature alone.
	if _, f, err := r.u.VerifyExpect(path, nil); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}

	for name, exp := range map[string]*Expect{
		"another version": {SHA256: good.SHA256, Version: "1.2.0", Channel: "testing"},
		"another channel": {SHA256: good.SHA256, Version: "1.1.0", Channel: "stable"},
		"another arch":    {SHA256: good.SHA256, Version: "1.1.0", Channel: "testing", Arch: "aarch64"},
		"another hash":    {SHA256: strings.Repeat("0", 64), Version: "1.1.0", Channel: "testing"},
	} {
		_, f, err := r.u.VerifyExpect(path, exp)
		if err == nil || !strings.Contains(err.Error(), ErrIndexMatch) {
			t.Errorf("%s: %v", name, err)
			if f != nil {
				f.Close()
			}
		}
	}

	// An older genuine file listed under a newer version number: signed by the right key, so it
	// verifies by itself, and is refused only because it is not what the index said.
	old := r.release(t, "1.0.5", 3)
	if _, f, err := r.u.VerifyExpect(old, &Expect{SHA256: sumOf(t, old), Version: "1.0.5", Channel: "testing"}); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	if _, _, err := r.u.VerifyExpect(old, &Expect{SHA256: sumOf(t, old), Version: "1.1.0", Channel: "testing"}); err == nil || !strings.Contains(err.Error(), "version 1.0.5, the index offered 1.1.0") {
		t.Errorf("an old file under a new number was accepted: %v", err)
	}

	// The hash is checked before the file is read as a release: a file that is not a release at all
	// with the wrong hash says the hash, not a format error.
	junk := filepath.Join(r.dir, "junk.fwi")
	os.WriteFile(junk, []byte("not a release"), 0o600)
	if _, _, err := r.u.VerifyExpect(junk, good); err == nil || !strings.Contains(err.Error(), ErrIndexMatch) || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("a wrong file said %v", err)
	}
}

// Install carries the expectation through, and a refusal leaves no boot environment behind.
func TestInstallRefusesAMismatchBeforeAnythingIsMade(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 5)
	_, err := r.u.Install(context.Background(), path, Options{By: "admin", How: "index", NoReboot: true, Expect: &Expect{SHA256: sumOf(t, path), Version: "1.3.0", Channel: "testing"}})
	if err == nil || !strings.Contains(err.Error(), ErrIndexMatch) {
		t.Fatalf("%v", err)
	}
	if p, _ := r.u.loadPrepared(); p != nil {
		t.Fatalf("a refused install left %+v prepared", p)
	}
	// Control: the matching expectation installs.
	if _, err := r.u.Install(context.Background(), path, Options{By: "admin", How: "index", NoReboot: true, Expect: &Expect{SHA256: sumOf(t, path), Version: "1.1.0", Channel: "testing"}}); err != nil {
		t.Fatalf("the matching install: %v", err)
	}
}
