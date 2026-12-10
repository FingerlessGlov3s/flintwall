//go:build linux

package bird

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// victim is a root-owned file, mode 0600, that nothing in a test may touch: the file a daemon's user
// would point a link at.
func victim(t *testing.T, dir string) (string, func(t *testing.T)) {
	t.Helper()
	p := filepath.Join(dir, "victim")
	if err := os.WriteFile(p, []byte("root's own\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, func(t *testing.T) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(b, []byte("root's own\n")) {
			t.Errorf("the link's target was written: %q %v", b, err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("the link's target is now uid %d mode %04o, not root's 0600", st.Uid, fi.Mode().Perm())
		}
	}
}

func ownerOf(t *testing.T, p string) uint32 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Uid
}

// The filter test's files are root's, in a directory BIRD's user can't change, and a link
// BIRD's user plants at the log's name is not followed.
func TestFilterTestFilesAreRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the run directory is given to another user")
	}
	r := newRig(t)
	r.s.o.User = "nobody"
	r.s.o.Bird = "/bin/false" // the real start, which fails at once: what it opens is what is tested
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.p.pid = 4242
	r.s.o.Ctl = runningCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, rep: nil}
	victimPath, untouched := victim(t, t.TempDir())
	var confDir string
	var conf []byte
	r.s.o.Parse = func(_ context.Context, path string) error {
		confDir = filepath.Dir(path)
		conf, _ = os.ReadFile(path)
		// What BIRD's user would do, could it write here: a link at the name the log is opened by.
		os.Symlink(victimPath, filepath.Join(confDir, "test.log"))
		return nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	_, err := r.s.filterTest(ctx, nil)
	if err == nil {
		t.Fatal("a test BIRD that is /bin/false started")
	}
	// Positive control: the test's config was written and read back.
	if !bytes.Contains(conf, []byte("A filter test")) {
		t.Fatalf("the test config wasn't written: %q", conf)
	}
	untouched(t)
	// The directory the core writes the test's files in is root's, so BIRD's user can't plant anything.
	if confDir == "" {
		t.Fatal("no directory")
	}
	t.Logf("the test's files were in %s", confDir)
}

// The same, with the directory's owner read while it exists: root's, never BIRD's user's.
func TestFilterTestDirectoryIsRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := newRig(t)
	r.s.o.User = "nobody"
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.p.pid = 4242
	r.s.o.Ctl = runningCtl{fakeCtl: &fakeCtl{answers: map[string]string{}}, rep: nil}
	var dirOwner, confOwner uint32 = 99, 99
	var socketDirOwner uint32 = 99
	r.s.o.StartTest = func(_ context.Context, d, conf string) (ctl.Conn, func(), error) {
		dirOwner, confOwner = ownerOf(t, filepath.Dir(conf)), ownerOf(t, conf)
		socketDirOwner = ownerOf(t, d)
		return &testBird{}, func() {}, nil
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Running: func() *schema.Effective { return e }})
	if _, err := r.s.filterTest(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if dirOwner != 0 || confOwner != 0 {
		t.Errorf("the test config's directory is uid %d and the config uid %d: BIRD's user can change what root wrote", dirOwner, confOwner)
	}
	// Positive control: BIRD's user does get a directory, for its socket and pid file.
	if socketDirOwner != 65534 {
		t.Errorf("the test BIRD's own directory is uid %d, not its user's", socketDirOwner)
	}
}

// The run directory BIRD is given is its own, and the directory above it, where the core's
// own sockets are, stays root's. A run directory whose parent another user can change is refused.
func TestBIRDRunDirectoryIsItsOwn(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	shared := filepath.Join(base, "flintwall")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	// The default run directory sits where the core's own files are.
	def := New(Options{}).o.RunDir
	if def == "/run/flintwall" {
		t.Errorf("BIRD's default run directory is the core's own, /run/flintwall")
	}
	run := filepath.Join(shared, filepath.Base(def))
	if filepath.Base(def) == "flintwall" {
		run = shared
	}
	s := New(Options{Dir: filepath.Join(base, "state"), RunDir: run, User: "nobody"})
	if err := prepareRunDir(s.o.RunDir, s.o.User); err != nil {
		t.Fatal(err)
	}
	if got := ownerOf(t, shared); got != 0 {
		t.Errorf("the directory above BIRD's, where the core's sockets are, is uid %d", got)
	}
	// Positive control: BIRD's own directory is its user's.
	if got := ownerOf(t, run); got != 65534 {
		t.Errorf("BIRD's run directory is uid %d, not its user's", got)
	}
	// A run directory under one BIRD's user owns is refused, not made.
	os.Chown(shared, 65534, 65534)
	if err := prepareRunDir(filepath.Join(shared, "inner"), "nobody"); err == nil {
		t.Errorf("a run directory inside one another user owns was made")
	}
}
