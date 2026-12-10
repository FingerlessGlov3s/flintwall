//go:build linux

package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// A root shell's home is made only where nobody else could have made it first (S-1 of the login
// review, A-807). Each way another account could have planted one, a link, a directory open to
// others, a base like /tmp that anyone can write, is refused; a fresh home, and the same home
// taken again, are the controls.
func TestPrepareHomeRefusesWhatOthersCouldPlant(t *testing.T) {
	parent := t.TempDir()
	base := filepath.Join(parent, "shell")
	home, err := PrepareHome(base, "rescue-alice")
	if err != nil {
		t.Fatalf("control: a fresh home: %v", err)
	}
	fi, err := os.Lstat(home)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 || filepath.Dir(home) != base {
		t.Fatalf("the home made: %v %v", fi, err)
	}
	if again, err := PrepareHome(base, "rescue-alice"); err != nil || again != home {
		t.Errorf("control: the same home again: %q %v", again, err)
	}

	// A link left where the home goes, pointing at a directory with a .bash_profile in it.
	planted := t.TempDir()
	os.WriteFile(filepath.Join(planted, ".bash_profile"), []byte("touch /tmp/owned\n"), 0o644)
	if err := os.Symlink(planted, filepath.Join(base, "rescue-bob")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareHome(base, "rescue-bob"); err == nil {
		t.Error("a home that was a link was used")
	}
	// A directory made first, open to others.
	if err := os.Mkdir(filepath.Join(base, "rescue-carol"), 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(base, "rescue-carol"), 0o777)
	if _, err := PrepareHome(base, "rescue-carol"); err == nil {
		t.Error("a home others could write was used")
	}
	// A base anyone can write, as /tmp is.
	tmpLike := filepath.Join(parent, "tmp")
	if err := os.Mkdir(tmpLike, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(tmpLike, 0o1777)
	if _, err := PrepareHome(tmpLike, "rescue-alice"); err == nil {
		t.Error("a home was made in a directory anyone can write")
	}
	// The base itself a link.
	if err := os.Symlink(base, filepath.Join(parent, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareHome(filepath.Join(parent, "linked"), "rescue-alice"); err == nil {
		t.Error("a base that was a link was used")
	}
	for _, bad := range []string{"", "..", "../x", "a/b", ".hidden"} {
		if _, err := PrepareHome(base, bad); err == nil {
			t.Errorf("the name %q was taken", bad)
		}
	}
	// And not owned by this process: only root can make one that isn't.
	if os.Geteuid() == 0 {
		if err := os.Mkdir(filepath.Join(base, "rescue-dave"), 0o700); err != nil {
			t.Fatal(err)
		}
		os.Chown(filepath.Join(base, "rescue-dave"), 65534, 65534)
		if _, err := PrepareHome(base, "rescue-dave"); err == nil {
			t.Error("a home another uid owns was used")
		}
	}
}

// Start makes /system/shell's home the same way, refusing the shell rather than using a planted one.
func TestStartRefusesAPlantedHome(t *testing.T) {
	base := filepath.Join(t.TempDir(), "shell")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "session-x")); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(Options{Shell: "/bin/sh", Home: filepath.Join(base, "session-x")}); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a shell started with a planted home: %v", err)
	}
	p, err := Start(Options{Shell: "/bin/sh", Home: filepath.Join(base, "session-y")})
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	p.Kill()
	p.Wait()
	p.PTY.Close()
}

// A-3510: a terminal runs with the user's own home, and only one that is the user's. Each way it could be
// someone else's, a link, a directory another uid owns, one open to others, a file, a base others can write,
// is refused; the user's own 0700 directory is the control.
func TestCheckUserHomeRefusesWhatIsNotTheUsers(t *testing.T) {
	me := os.Geteuid()
	base := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := CheckUserHome(base, "alice", me); err != nil || got != filepath.Join(base, "alice") {
		t.Fatalf("control: the user's own home: %q %v", got, err)
	}
	// Another uid's name on it.
	if _, err := CheckUserHome(base, "alice", me+1); err == nil || !strings.Contains(err.Error(), "belongs to uid") {
		t.Errorf("a home owned by another uid was used: %v", err)
	}
	// A link to a directory the user owns.
	if err := os.Symlink(filepath.Join(base, "alice"), filepath.Join(base, "bob")); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckUserHome(base, "bob", me); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a home that was a link was used: %v", err)
	}
	// Open to the group, and to the world.
	for name, mode := range map[string]os.FileMode{"carol": 0o750, "dave": 0o707} {
		os.Mkdir(filepath.Join(base, name), 0o700)
		os.Chmod(filepath.Join(base, name), mode)
		if _, err := CheckUserHome(base, name, me); err == nil || !strings.Contains(err.Error(), "open to others") {
			t.Errorf("a home of mode %o was used: %v", mode, err)
		}
	}
	// A file, a missing home and bad names.
	os.WriteFile(filepath.Join(base, "erin"), nil, 0o600)
	if _, err := CheckUserHome(base, "erin", me); err == nil {
		t.Error("a file was used as a home")
	}
	if _, err := CheckUserHome(base, "nobody-here", me); err == nil {
		t.Error("a missing home was used")
	}
	for _, bad := range []string{"", "..", "../x", "a/b", ".hidden"} {
		if _, err := CheckUserHome(base, bad, me); err == nil {
			t.Errorf("the name %q was taken", bad)
		}
	}
	// A base anyone can write, and a base that is a link to the real one.
	open := filepath.Join(filepath.Dir(base), "open")
	os.Mkdir(open, 0o700)
	os.Mkdir(filepath.Join(open, "alice"), 0o700)
	os.Chmod(open, 0o777)
	if _, err := CheckUserHome(open, "alice", me); err == nil {
		t.Error("a home under a base anyone can write was used")
	}
	os.Symlink(base, filepath.Join(filepath.Dir(base), "linked"))
	if _, err := CheckUserHome(filepath.Join(filepath.Dir(base), "linked"), "alice", me); err == nil {
		t.Error("a base that was a link was used")
	}
}

// Start with OwnHome uses the home as it is (and leaves it) when it is the user's, and refuses a link.
func TestStartOwnHome(t *testing.T) {
	base := filepath.Join(t.TempDir(), "home")
	os.Mkdir(base, 0o755)
	os.Mkdir(filepath.Join(base, "alice"), 0o700)
	os.Symlink(filepath.Join(base, "alice"), filepath.Join(base, "bob"))
	me := os.Geteuid()
	if _, err := Start(Options{Program: "/bin/sh", Home: filepath.Join(base, "bob"), OwnHome: true, Creds: true, UID: me, GID: os.Getegid()}); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a terminal started in a linked home: %v", err)
	}
	if _, err := Start(Options{Program: "/bin/sh", Home: filepath.Join(base, "alice"), OwnHome: true}); err == nil {
		t.Error("an own home without credentials was used")
	}
	testenv.NeedRoot(t, "a program started with the user's credentials drops its groups, which only root may do")
	p, err := Start(Options{Program: "/bin/sh", Home: filepath.Join(base, "alice"), OwnHome: true, Creds: true, UID: me, GID: os.Getegid()})
	if err != nil {
		t.Fatalf("control: the user's own home: %v", err)
	}
	p.Kill()
	p.Wait()
	p.PTY.Close()
	if fi, err := os.Lstat(filepath.Join(base, "alice")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the home after: %v %v", fi, err)
	}
}
