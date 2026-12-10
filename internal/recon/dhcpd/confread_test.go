package dhcpd

import (
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/safefs"
)

// The core reads back from Kea's directory no more than what it wrote and a margin; a
// file the core has not written yet is held to the fixed bound, which is far below what the bound
// used to be.
func TestConfigReadIsBoundedByWhatWasWritten(t *testing.T) {
	s := &Subsystem{}
	if got := s.confLimit(0); got != maxConfig || maxConfig > 64<<20 {
		t.Fatalf("limit before any write %d (max %d)", got, maxConfig)
	}
	s.cfgSize = [2]int64{1000 + 1, 0}
	l := s.confLimit(0)
	if l < 1000 || l > 1000+1000/8+64<<10 {
		t.Fatalf("limit after a 1000-byte write: %d", l)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "kea-dhcp4.conf")
	// Positive control: the config as written, and Kea's own small drift, are read.
	if err := os.WriteFile(p, make([]byte, 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := safefs.ReadFile(p, l); err != nil || len(b) != 1000 {
		t.Fatalf("a config of the written size: %d %v", len(b), err)
	}
	// A file far over what was written is refused, not read.
	if err := os.WriteFile(p, make([]byte, l+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := safefs.ReadFile(p, l); err == nil {
		t.Fatalf("a file over the limit was read: %d bytes", len(b))
	}
}
