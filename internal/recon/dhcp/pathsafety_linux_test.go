//go:build linux

package dhcp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// The same cause as the other state-directory tests, in dhcpcd's directory, which its user owns: the DUID the core writes
// there, and the lease files it reads to send to an HA peer, are never written or read through a
// link that user plants, and a FIFO doesn't hold the read.
func TestDhcpcdDirectoryLinksAreNotFollowed(t *testing.T) {
	testenv.NeedRoot(t, "the directory belongs to another user")
	base := t.TempDir()
	db := filepath.Join(base, "dhcpcd")
	os.Mkdir(db, 0o755)
	os.Chown(db, 65534, 65534)
	victim := filepath.Join(base, "victim")
	os.WriteFile(victim, []byte("root's own\n"), 0o600)
	os.Symlink(victim, filepath.Join(db, "duid"))
	secret := filepath.Join(base, "secret")
	os.WriteFile(secret, []byte("root's secret"), 0o600)
	os.Symlink(secret, filepath.Join(db, "eth0.lease"))
	if err := os.WriteFile(filepath.Join(db, "eth0.lease6"), []byte("a lease"), 0o640); err != nil {
		t.Fatal(err)
	}
	p := &proc{o: Options{DBDir: db}}
	if err := p.WriteDUID("00:01:00:01:aa:bb"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); !bytes.Equal(b, []byte("root's own\n")) {
		t.Errorf("the DUID was written through a link: %q", b)
	}
	// Positive control: the DUID is there, and read back.
	if got := p.ReadDUID(); got != "00:01:00:01:aa:bb" {
		t.Errorf("the DUID read back: %q", got)
	}
	s := &Subsystem{o: Options{DBDir: db}}
	if b, _, ok := s.WANLease("eth0", 4); ok || strings.Contains(string(b), "secret") {
		t.Errorf("a lease file that is a link was read: %q", b)
	}
	if b := p.LeaseFile("eth0", 4); strings.Contains(string(b), "secret") {
		t.Errorf("a lease file that is a link was read: %q", b)
	}
	// Positive control: a regular lease file is read.
	if b, _, ok := s.WANLease("eth0", 6); !ok || string(b) != "a lease" {
		t.Errorf("a regular lease file: %q %v", b, ok)
	}
	os.Remove(filepath.Join(db, "eth0.lease"))
	syscall.Mkfifo(filepath.Join(db, "eth0.lease"), 0o600)
	done := make(chan struct{})
	go func() { s.WANLease("eth0", 4); p.LeaseFile("eth0", 4); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("a FIFO at a lease file's name held the read")
	}
}
