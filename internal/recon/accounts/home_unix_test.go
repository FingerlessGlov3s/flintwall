//go:build unix

package accounts

import (
	"os"
	"path/filepath"
	"testing"
)

// A user's home is theirs alone, and the directory holding the homes can be passed through, or
// nobody reaches their own (A-464). One the core made closed before is opened to passing through.
func TestHomesCanBeReached(t *testing.T) {
	root := t.TempDir()
	homes := filepath.Join(root, "home")
	uid, gid := os.Getuid(), os.Getgid()
	if err := makeHome(filepath.Join(homes, "alice"), uid, gid, nil); err != nil {
		t.Fatal(err)
	}
	mode := func(p string) os.FileMode {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	if m := mode(homes); m&0o011 != 0o011 {
		t.Errorf("the homes' directory is %o, which others can't pass through", m)
	}
	if m := mode(filepath.Join(homes, "alice")); m != 0o700 {
		t.Errorf("the home is %o", m)
	}
	// Control: a directory closed as the old code made it is opened by the next pass.
	if err := os.Chmod(homes, 0o700); err != nil {
		t.Fatal(err)
	}
	if mode(homes)&0o011 != 0 {
		t.Fatal("control: the directory isn't closed")
	}
	if err := makeHome(filepath.Join(homes, "bob"), uid, gid, nil); err != nil {
		t.Fatal(err)
	}
	if m := mode(homes); m&0o011 != 0o011 {
		t.Errorf("a closed homes' directory stays %o", m)
	}
}
