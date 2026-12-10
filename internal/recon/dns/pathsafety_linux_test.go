//go:build linux

package dns

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// The trust anchor's directory is unbound's. A link unbound's user plants at the anchor's
// name, dangling so it looks missing, is not followed when root writes the anchor, for the main
// resolver and for a view.
func TestTrustAnchorLinkIsNotFollowed(t *testing.T) {
	testenv.NeedRoot(t, "the trust directory belongs to another user")
	base := t.TempDir()
	rootKey := filepath.Join(base, "root.key.packaged")
	os.WriteFile(rootKey, []byte(". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"), 0o644)
	s := New(Options{Paths: Paths{Dir: filepath.Join(base, "unbound"), User: "nobody"}, RootKey: rootKey, ViewDir: filepath.Join(base, "views")})
	view := s.viewPaths("v1")
	for _, p := range []Paths{s.o.Paths, view} {
		trust := filepath.Dir(p.Anchor())
		os.MkdirAll(trust, 0o755)
		os.Chown(trust, 65534, 65534)
		// unbound's user: a dangling link where the anchor goes, to a file root would make and give it.
		if err := os.Symlink(filepath.Join(base, "made-"+filepath.Base(p.Dir)), p.Anchor()); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.dirs(Rendered{}); err != nil {
		t.Fatal(err)
	}
	if err := s.prepareView(ViewRendered{Name: "v1"}, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []Paths{s.o.Paths, view} {
		made := filepath.Join(base, "made-"+filepath.Base(p.Dir))
		if _, err := os.Lstat(made); err == nil {
			t.Errorf("root made %s through the link at %s", made, p.Anchor())
		}
		// Positive control: the anchor is there, a regular file of unbound's user's, with the packaged text.
		fi, err := os.Lstat(p.Anchor())
		if err != nil || !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Uid != 65534 {
			t.Errorf("the anchor at %s: %v %v", p.Anchor(), fi, err)
			continue
		}
		if b, _ := os.ReadFile(p.Anchor()); !bytes.Contains(b, []byte("20326")) {
			t.Errorf("the anchor at %s isn't the packaged one: %q", p.Anchor(), b)
		}
	}
}
