//go:build linux

package masterkey

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// F-4: the key, sealed and recovery files are checked for mode. Controls: a 0600 file owned by the
// expected uid is not listed, and nor is a file that isn't there.
func TestExposedFilesByMode(t *testing.T) {
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{KeyFileName: 0o644, SealedFileName: 0o600, RecoveryFileName: 0o640} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	got := exposedFiles(dir, os.Getuid())
	slices.Sort(got)
	want := []string{KeyFileName, RecoveryFileName}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("exposed %v, want %v", got, want)
	}
	// Another expected owner makes the 0600 file exposed too: the owner is checked.
	if all := exposedFiles(dir, os.Getuid()+1); !slices.Contains(all, SealedFileName) {
		t.Errorf("a file owned by someone else wasn't listed: %v", all)
	}
	if none := exposedFiles(t.TempDir(), os.Getuid()); len(none) != 0 {
		t.Errorf("an empty directory has exposed files: %v", none)
	}
}
