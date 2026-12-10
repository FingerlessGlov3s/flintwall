//go:build linux

package logging

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// With logd not answering, the core keeps logd's config in logd's directory, which logd's
// user owns. Links that user plants at the names the core writes and reads are not followed, and a
// FIFO at the kept config's name doesn't hold the reconciler.
func TestKeptConfigIgnoresLinksInLogdsDirectory(t *testing.T) {
	testenv.NeedRoot(t, "the directory belongs to another user")
	base := t.TempDir()
	dir := filepath.Join(base, "logd")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chown(dir, 65534, 65534) // logd's user's, as on a box
	victims := map[string]string{}
	for _, n := range []string{"victim-new", "victim-kept"} {
		p := filepath.Join(base, n)
		os.WriteFile(p, []byte("root's own\n"), 0o600)
		victims[n] = p
	}
	// What logd's user plants: a link at the temporary name, and at the kept config itself.
	os.Symlink(victims["victim-new"], filepath.Join(dir, "config.json.new"))
	os.Symlink(victims["victim-kept"], filepath.Join(dir, "config.json"))
	kept := filepath.Join(dir, "config.json")
	s := New(Options{Client: &fake{down: true}, Kept: kept})
	ctx := context.Background()
	d, _ := s.Desired(eff(t, collector))
	if err := s.Apply(ctx, s.Plan(d, nil)); err != nil {
		t.Fatal(err)
	}
	for n, p := range victims {
		b, _ := os.ReadFile(p)
		fi, _ := os.Stat(p)
		if !bytes.Equal(b, []byte("root's own\n")) || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Errorf("%s was written or given away through a link: %q uid %d", n, b, fi.Sys().(*syscall.Stat_t).Uid)
		}
	}
	// Positive control: the config was kept, as a regular file of logd's user's.
	fi, err := os.Lstat(kept)
	if err != nil || !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Uid != 65534 {
		t.Fatalf("the kept config: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(kept); !bytes.Contains(b, []byte("graylog")) {
		t.Errorf("the kept config isn't the committed one: %s", b)
	}

	// A FIFO at the kept config's name: Actual reads what's kept, and must not wait on it for ever.
	os.Remove(kept)
	if err := syscall.Mkfifo(kept, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Actual(ctx); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Actual with a FIFO kept: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("Actual waited on a FIFO at the kept config's name")
	}
	// And a link to a large file is not read.
	os.Remove(kept)
	big := filepath.Join(base, "big")
	f, _ := os.Create(big)
	f.Truncate(64 << 20)
	f.Close()
	os.Symlink(big, kept)
	st, err := s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.(State).Hash == d.(State).Hash {
		t.Errorf("a link at the kept config was read as the config")
	}
}
