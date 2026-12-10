package web

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	webproc "flintwall.org/flintwall/internal/web"
)

// A taken-over web process puts a link at one of its three names, pointing at a file of root's. The
// core's write replaces the link and leaves the target's mode alone (it used to chmod through it,
// 0600 and then 0400). The control is the target of an unrelated, honest write, which keeps its mode.
func TestWriteFileNeverFollowsALinkInTheWebDirectory(t *testing.T) {
	s := filesSub(t)
	if err := s.writeFiles(Desired{Cert: "first", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("root's"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{webproc.CertFile, webproc.KeyFile} {
		p := filepath.Join(s.o.Dir, name)
		os.Remove(p)
		if err := os.Symlink(victim, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.writeFiles(Desired{Cert: "second", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(victim)
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("the link's target was chmodded: %v", fi.Mode())
	}
	if b, _ := os.ReadFile(victim); string(b) != "root's" {
		t.Errorf("the link's target was written: %q", b)
	}
	if li, err := os.Lstat(filepath.Join(s.o.Dir, webproc.CertFile)); err != nil || !li.Mode().IsRegular() {
		t.Errorf("the name is still not a plain file: %v %v", li, err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.o.Dir, webproc.CertFile)); string(b) != "second" {
		t.Errorf("the certificate file: %q", b)
	}
}

// A FIFO at one of the names must not hold the core in open, and a link is not read.
func TestActualIgnoresAFifoAndALinkInTheWebDirectory(t *testing.T) {
	s := filesSub(t)
	if err := s.writeFiles(Desired{Cert: "c", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(s.o.Dir, webproc.CertFile)
	os.Remove(cert)
	if err := unix.Mkfifo(cert, 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(s.o.Dir, webproc.KeyFile)
	os.Remove(key)
	if err := os.Symlink("/etc/hostname", key); err != nil {
		t.Fatal(err)
	}
	st, err := s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := st.(Actual)
	if _, ok := a.Files[webproc.CertFile]; ok {
		t.Error("a FIFO was read")
	}
	if _, ok := a.Files[webproc.KeyFile]; ok {
		t.Error("a link was followed")
	}
	if _, ok := a.Files[webproc.SettingsFile]; !ok {
		t.Error("control: the settings file isn't read")
	}
}
