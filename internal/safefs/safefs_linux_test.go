//go:build linux
// T-PATH-1: root never acts through a link a daemon user plants (A-1960).

package safefs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func owner(t *testing.T, p string) (uint32, os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Uid, fi.Mode()
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "reg")
	os.WriteFile(reg, []byte("hello"), 0o600)
	// Positive control.
	if b, err := ReadFile(reg, 5); err != nil || string(b) != "hello" {
		t.Fatalf("a regular file: %q %v", b, err)
	}
	if _, err := ReadFile(reg, 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	link := filepath.Join(dir, "link")
	os.Symlink(reg, link)
	if _, err := ReadFile(link, 100); !errors.Is(err, ErrLink) {
		t.Errorf("a link: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	unix.Mkfifo(fifo, 0o600)
	done := make(chan error, 1)
	go func() { _, err := ReadFile(fifo, 100); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("a FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO held the read")
	}
	if _, err := ReadFile("/dev/zero", 100); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a device: %v", err)
	}
	if _, err := ReadFile(filepath.Join(dir, "none"), 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file is not ErrNotExist: %v", err)
	}
	// The tail of a long file.
	os.WriteFile(reg, []byte("0123456789"), 0o600)
	if b, err := ReadTail(reg, 4); err != nil || string(b) != "6789" {
		t.Errorf("the tail: %q %v", b, err)
	}
	if _, err := ReadTail(link, 4); !errors.Is(err, ErrLink) {
		t.Errorf("the tail of a link: %v", err)
	}
}

func TestWriteFileReplacesALinkAndSetsTheOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: gives the file to another user")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("root's own"), 0o600)
	p := filepath.Join(dir, "conf")
	os.Symlink(victim, p)
	if err := WriteFile(p, []byte("new"), 0o640, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); !bytes.Equal(b, []byte("root's own")) {
		t.Errorf("the link's target was written: %q", b)
	}
	if uid, _ := owner(t, victim); uid != 0 {
		t.Errorf("the link's target was given to %d", uid)
	}
	// Positive control: the file is there, regular, the user's, with the mode asked for.
	uid, mode := owner(t, p)
	if !mode.IsRegular() || uid != 65534 || mode.Perm() != 0o640 {
		t.Errorf("the file: uid %d mode %v", uid, mode)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Errorf("the file holds %q", b)
	}
	// Nothing temporary is left.
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Errorf("left in the directory: %v", ents)
	}
	// Create: a link at the name is removed, not followed.
	os.Remove(p)
	os.Symlink(victim, p)
	f, err := Create(p, 0o640, 65534, -1)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("log")
	f.Close()
	if b, _ := os.ReadFile(victim); !bytes.Equal(b, []byte("root's own")) {
		t.Errorf("Create wrote the link's target: %q", b)
	}
	if uid, mode := owner(t, p); uid != 65534 || !mode.IsRegular() {
		t.Errorf("Create made uid %d %v", uid, mode)
	}
}

func TestMkdirOwned(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	os.Chmod(base, 0o755)
	d := filepath.Join(base, "daemon")
	if err := MkdirOwned(d, 0o750, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if uid, mode := owner(t, d); uid != 65534 || mode.Perm() != 0o750 || !mode.IsDir() {
		t.Errorf("made uid %d %v", uid, mode)
	}
	// Again, with a wider mode on it: put back.
	os.Chmod(d, 0o777)
	if err := MkdirOwned(d, 0o750, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, mode := owner(t, d); mode.Perm() != 0o750 {
		t.Errorf("mode %v", mode)
	}
	// Inside a directory another user owns: refused, and nothing made.
	inner := filepath.Join(d, "inner")
	if err := MkdirOwned(inner, 0o750, 65534, 65534); !errors.Is(err, ErrUnsafeParent) {
		t.Errorf("inside another user's directory: %v", err)
	}
	if _, err := os.Lstat(inner); err == nil {
		t.Errorf("made %s", inner)
	}
	// A group-writable parent is refused too.
	gw := filepath.Join(base, "gw")
	os.Mkdir(gw, 0o775)
	os.Chmod(gw, 0o775)
	if err := MkdirOwned(filepath.Join(gw, "x"), 0o750, -1, -1); !errors.Is(err, ErrUnsafeParent) {
		t.Errorf("in a group-writable directory: %v", err)
	}
	// A link at the name, made by another user: refused, its target left alone.
	target := filepath.Join(base, "target")
	os.Mkdir(target, 0o700)
	l := filepath.Join(base, "l")
	os.Symlink(target, l)
	unix.Lchown(l, 65534, 65534)
	if err := MkdirOwned(l, 0o755, 65534, 65534); err == nil {
		t.Errorf("a link another user made was followed")
	}
	if uid, _ := owner(t, target); uid != 0 {
		t.Errorf("the link's target was given to %d", uid)
	}
	// A link root made, as the image's /var/lib/<daemon> are: followed, its target given.
	unix.Lchown(l, 0, 0)
	if err := MkdirOwned(l, 0o750, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if uid, _ := owner(t, target); uid != 65534 {
		t.Errorf("a root-made link's target is uid %d", uid)
	}
	// And a dangling one root made: what it names is made.
	dl := filepath.Join(base, "dl")
	os.Symlink(filepath.Join(base, "later"), dl)
	if err := MkdirOwned(dl, 0o750, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if uid, mode := owner(t, filepath.Join(base, "later")); uid != 65534 || !mode.IsDir() {
		t.Errorf("a dangling root-made link's target: uid %d %v", uid, mode)
	}
}

func TestWriteFileAtSetsTheTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lease")
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	if err := WriteFileAt(p, []byte("x"), 0o640, -1, -1, at); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.ModTime().Equal(at) {
		t.Errorf("the time: %v %v", fi.ModTime(), err)
	}
	// Control: without a time, it's now.
	WriteFile(p, []byte("y"), 0o640, -1, -1)
	if fi, _ := os.Stat(p); fi.ModTime().Equal(at) {
		t.Errorf("the time stayed")
	}
}

// ChownTree changes a link as itself and never what it points to, and leaves alone what remap leaves
// alone (the control). Run as root.
func TestChownTreeDoesNotFollowLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(root, "link"))
	os.Symlink("/nonexistent", filepath.Join(root, "dangling"))
	os.WriteFile(filepath.Join(root, "file"), []byte("y"), 0o600)
	os.Lchown(filepath.Join(root, "file"), 5, 5)
	os.Lchown(filepath.Join(root, "link"), 5, 5)
	err := ChownTree(root, func(uid, gid uint32) (uint32, uint32, bool) {
		if uid == 5 {
			return 7777, 7777, true
		}
		return 0, 0, false
	})
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	for _, n := range []string{"file", "link"} {
		unix.Lstat(filepath.Join(root, n), &st)
		if st.Uid != 7777 {
			t.Errorf("%s is %d, want 7777", n, st.Uid)
		}
	}
	unix.Lstat(outside, &st)
	if st.Uid != 0 {
		t.Errorf("the file a link points to was changed to %d", st.Uid)
	}
	unix.Lstat(filepath.Join(root, "dangling"), &st)
	if st.Uid != 0 {
		t.Errorf("a link remap did not name was changed to %d", st.Uid)
	}
	// The root itself must not be a link.
	if err := ChownTree(filepath.Join(root, "link"), func(uint32, uint32) (uint32, uint32, bool) { return 1, 1, true }); err == nil {
		t.Error("a link was taken as the tree's root")
	}
}
