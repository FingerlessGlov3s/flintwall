//go:build linux

package fw

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// An operator's database file copied over in place is truncated and rewritten under whatever
// reads it. The held copy is in memory of its own, so the next lookup reads what it read, and does not
// fault. A fault here ends the test binary, which is how it fails.
func TestHeldDatabaseSurvivesItsFileBeingTruncated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	mem, _, err := mapDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unmapDatabase(mem)
	if err := os.Truncate(path, 0); err != nil { // cp new old begins with this
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mem, want) {
		t.Error("the held copy changed with the file")
	}
	// The same through the unlocked read the city file takes, and the control: a file that is whole.
	b, err := readDatabaseFile(path)
	if err != nil || string(b) != "short" {
		t.Errorf("read of the new file: %q, %v", b, err)
	}
}
