package web

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	webproc "flintwall.org/flintwall/internal/web"
)

func filesSub(t *testing.T) *Subsystem {
	t.Helper()
	return New(Options{Dir: filepath.Join(t.TempDir(), "web"), Binary: "x", UID: -1, GID: -1,
		Secrets: fakeSecrets{"k": []byte("key bytes")}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
}

// The web process's account owns its directory, so what the core reads back from it is bounded: a
// file of any size at one of the three names is not read whole. The control is the same name with a
// normal file, which is read and hashed.
func TestActualBoundsWhatItReadsFromTheWebDirectory(t *testing.T) {
	s := filesSub(t)
	if err := s.writeFiles(Desired{Cert: "cert text", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	st, err := s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := st.(Actual)
	for _, f := range []string{webproc.CertFile, webproc.KeyFile, webproc.SettingsFile} {
		if a.Files[f] == "" {
			t.Fatalf("control: %s isn't read back: %v", f, a.Files)
		}
	}
	big := filepath.Join(s.o.Dir, webproc.CertFile)
	if err := safeReplace(big, []byte(strings.Repeat("x", maxWebFile+1))); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Actual(context.Background())
	if h, ok := st.(Actual).Files[webproc.CertFile]; ok {
		t.Errorf("a file over the limit was read and hashed: %s", h)
	}
	if _, ok := st.(Actual).Files[webproc.KeyFile]; !ok {
		t.Error("control: the key, untouched, is no longer read")
	}
}

func safeReplace(path string, b []byte) error {
	os.Remove(path)
	return os.WriteFile(path, b, 0o600)
}

// The files the web process reads are the core's and read-only, on any system: no write bit for anyone
// (0400 on Linux, the read-only attribute elsewhere). The control is the file's content.
func TestWebFilesAreReadOnly(t *testing.T) {
	s := filesSub(t)
	if err := s.writeFiles(Desired{Cert: "cert text", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{webproc.CertFile, webproc.KeyFile, webproc.SettingsFile} {
		st, err := os.Stat(filepath.Join(s.o.Dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o222 != 0 {
			t.Errorf("%s is writable: %v", f, st.Mode())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(s.o.Dir, webproc.CertFile)); string(b) != "cert text" {
		t.Errorf("control, the certificate: %q", b)
	}
	// And written again over the read-only file.
	if err := s.writeFiles(Desired{Cert: "second", KeyRef: "k"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.o.Dir, webproc.CertFile)); string(b) != "second" {
		t.Errorf("rewritten: %q", b)
	}
}
