//go:build linux

package netattach

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// Sweep removes the plain files named for a container nobody holds, in both directories, and leaves a
// held container's, a name that is not ours, a directory, and a name with something bound on it (the
// control for each; the bound one needs root). NETRUN-1.
func TestSweepLeftoverNamespaceFiles(t *testing.T) {
	oldNS, oldUS := NSDir, UserNSDir
	NSDir, UserNSDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { NSDir, UserNSDir = oldNS, oldUS })
	touch := func(dir, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o444); err != nil {
			t.Fatal(err)
		}
		return p
	}
	goneNS, goneUS := touch(NSDir, "fw-01GONE"), touch(UserNSDir, "fw-01GONE")
	heldNS, heldUS := touch(NSDir, "fw-01HELD"), touch(UserNSDir, "fw-01HELD")
	other := touch(NSDir, "my-own-namespace")
	bare := touch(NSDir, "fw-")
	dir := filepath.Join(NSDir, "fw-01DIR")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var boundPath string
	if os.Geteuid() == 0 {
		boundPath = touch(NSDir, "fw-01BOUND")
		// A real mount on it, as a live namespace has: a bind of a file.
		src := touch(t.TempDir(), "src")
		if err := unix.Mount(src, boundPath, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Unmount(boundPath, unix.MNT_DETACH) })
	}
	got, err := Sweep(func(id string) bool { return id == "01HELD" })
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got.Removed)
	want := []string{goneNS, goneUS}
	slices.Sort(want)
	if !slices.Equal(got.Removed, want) {
		t.Fatalf("removed %v, want %v", got.Removed, want)
	}
	for _, p := range []string{goneNS, goneUS} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there", p)
		}
	}
	for _, p := range []string{heldNS, heldUS, other, bare, dir} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	if boundPath != "" {
		if _, err := os.Lstat(boundPath); err != nil {
			t.Errorf("a name with something bound on it was removed: %v", err)
		}
		if !slices.Equal(got.Bound, []string{boundPath}) {
			t.Errorf("bound %v, want %v", got.Bound, []string{boundPath})
		}
	} else {
		t.Log("not root: the bound-name case was not run")
	}
	// Again: nothing is left to remove.
	again, err := Sweep(func(id string) bool { return id == "01HELD" })
	if err != nil || len(again.Removed) != 0 {
		t.Fatalf("a second sweep removed %v (%v)", again.Removed, err)
	}
}
