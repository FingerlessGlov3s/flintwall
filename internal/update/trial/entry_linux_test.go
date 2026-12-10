//go:build linux

package trial

import (
	"os"
	"path/filepath"
	"testing"
)

// The entry file is what tells a boot it is the trial's, and a power cut must not leave it empty. It is
// replaced whole, as the record is, never truncated in place: found by OS test 41, where a reset in the
// reboot countdown left it empty and the trial's boot ran no health check. A file replaced by rename is
// another file; one truncated in place is the same one, which is what this tells apart.
func TestEntryFileIsReplacedNotTruncated(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	r := &Record{ID: "a", Entry: "000C", Dataset: "zroot/ROOT/fw-1.1.0"}
	r.Reached(StageArmed, "", t0)
	if err := s.Save(r); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.Dir, EntryFile)
	first, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "000C\n" {
		t.Fatalf("the entry file holds %q", b)
	}
	if err := s.Save(r); err != nil {
		t.Fatal(err)
	}
	second, _ := os.Stat(p)
	if os.SameFile(first, second) {
		t.Error("the entry file was rewritten in place: a power cut can leave it empty")
	}
	if b, _ := os.ReadFile(p); string(b) != "000C\n" {
		t.Errorf("after the second save the entry file holds %q", b)
	}
	if _, err := os.Stat(p + ".tmp"); err == nil {
		t.Error("a temporary file is left beside it")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm()&0o044 == 0 {
		t.Errorf("the boot's shell library reads it as another user than the core's: %v", fi.Mode())
	}
}
