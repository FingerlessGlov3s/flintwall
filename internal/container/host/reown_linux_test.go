//go:build linux

package host

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/testenv"
)

func owner(t *testing.T, p string) (uint32, uint32) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Uid, st.Gid
}

// A root clone is re-owned once even when a file has two names, and again after a walk that stopped
// part way leaves the files it did. Expected owners come from the image's own ids plus the
// container's base, worked out here, not from the walk. Run as root (the lab VMs); the control is a file
// outside the container's range, which stays, and a link, which is changed as itself and not followed.
func TestReownHardlinksAndRestart(t *testing.T) {
	testenv.NeedRoot(t, "chown is root's")
	const base = 1_000_000
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("host file"), 0o600)
	os.Chown(outside, 0, 0)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "etc", "deep"), 0o755))
	must(os.MkdirAll(filepath.Join(root, "bin"), 0o755))
	must(os.WriteFile(filepath.Join(root, "etc", "shadow"), []byte("x"), 0o600))
	must(os.Link(filepath.Join(root, "etc", "shadow"), filepath.Join(root, "bin", "shadow-link")))
	must(os.Link(filepath.Join(root, "etc", "shadow"), filepath.Join(root, "etc", "deep", "shadow-link2")))
	must(os.WriteFile(filepath.Join(root, "etc", "app"), []byte("y"), 0o644))
	must(os.Symlink(outside, filepath.Join(root, "etc", "out-link")))
	must(os.WriteFile(filepath.Join(root, "etc", "stray"), []byte("z"), 0o644))
	ids := map[string][2]int{ // image uid and gid
		"": {0, 0}, "etc": {0, 0}, "etc/deep": {33, 33}, "bin": {0, 0}, "etc/shadow": {0, 42}, "etc/app": {1000, 1000},
		"etc/out-link": {0, 0}, "etc/stray": {70000, 70000}, // past the range
	}
	for rel, id := range ids {
		must(os.Lchown(filepath.Join(root, rel), id[0], id[1]))
	}
	want := func(rel string) (uint32, uint32) {
		id := ids[rel]
		if id[0] >= 65536 {
			return uint32(id[0]), uint32(id[1])
		}
		return uint32(id[0] + base), uint32(id[1] + base)
	}
	check := func(when string) {
		t.Helper()
		for rel := range ids {
			u, g := owner(t, filepath.Join(root, rel))
			wu, wg := want(rel)
			if u != wu || g != wg {
				t.Errorf("%s: %q is %d:%d, want %d:%d", when, rel, u, g, wu, wg)
			}
		}
		for _, l := range []string{"bin/shadow-link", "etc/deep/shadow-link2"} {
			u, g := owner(t, filepath.Join(root, l))
			if wu, wg := want("etc/shadow"); u != wu || g != wg {
				t.Errorf("%s: the hardlink %q is %d:%d, want %d:%d", when, l, u, g, wu, wg)
			}
		}
		if u, g := owner(t, outside); u != 0 || g != 0 {
			t.Errorf("%s: a file a link points to was changed to %d:%d", when, u, g)
		}
	}
	// A walk that stopped part way: only the first directory's worth was moved.
	must(os.Lchown(filepath.Join(root, "etc", "shadow"), 0+base, 42+base))
	must(os.Lchown(filepath.Join(root, "etc", "app"), 1000+base, 1000+base))
	if err := safefs.ChownTree(root, reownRemap(0, base)); err != nil {
		t.Fatal(err)
	}
	check("after a rerun over a half-done walk")
	// And again: nothing more moves.
	if err := safefs.ChownTree(root, reownRemap(0, base)); err != nil {
		t.Fatal(err)
	}
	check("after the walk ran twice")
	// Back to the host's ids (userns off): the same, in reverse.
	if err := safefs.ChownTree(root, reownRemap(base, 0)); err != nil {
		t.Fatal(err)
	}
	for rel, id := range ids {
		u, g := owner(t, filepath.Join(root, rel))
		if u != uint32(id[0]) || g != uint32(id[1]) {
			t.Errorf("back to host ids: %q is %d:%d, want %d:%d", rel, u, g, id[0], id[1])
		}
	}
}
