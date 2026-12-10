package login

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// After a rollback, an older helper reads the cache a newer core wrote: a field it doesn't know is
// ignored, so logins go on until the older core writes its own (A-610). Damage still fails.
func TestCacheFromANewerVersion(t *testing.T) {
	d := t.TempDir()
	v := strconv.Itoa(Version)
	if err := os.WriteFile(filepath.Join(d, UsersFile), []byte(`{"version":`+v+`,"a-field-from-a-newer-version":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d, false); err != nil {
		t.Errorf("a newer version's cache, same format version: %v", err)
	}
	_ = os.WriteFile(filepath.Join(d, UsersFile), []byte(`{"version":`+v+`,`), 0o644)
	if _, err := Open(d, false); err == nil {
		t.Error("a damaged cache opened")
	}
}
