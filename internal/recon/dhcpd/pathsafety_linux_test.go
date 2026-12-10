//go:build linux

package dhcpd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testenv"
)

// Kea's run directory is its user's. Links that user plants at the names the core writes
// there (the check copy, the config's temporary, the hook script's temporary and the output Kea is
// given) are not followed, and the config read back is not read through a link.
func TestKeaDirectoryLinksAreNotFollowed(t *testing.T) {
	testenv.NeedRoot(t, "the directory belongs to another user")
	base := t.TempDir()
	run := filepath.Join(base, "kea")
	os.Mkdir(run, 0o750)
	os.Chown(run, 65534, 65534)
	names := []string{".check-4.conf", "kea-dhcp4.conf.tmp", "lease-hook4.tmp", "kea-dhcp4.out"}
	victims := map[string]string{}
	for _, n := range names {
		v := filepath.Join(base, "victim"+n)
		os.WriteFile(v, []byte("root's own\n"), 0o600)
		victims[n] = v
		if err := os.Symlink(v, filepath.Join(run, n)); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(Options{User: "nobody", Kea4: "/bin/true", Kea6: "/bin/true", Hook: "/bin/true", HookSocket: filepath.Join(base, "hook.sock"),
		Paths:    kea.Paths{RunDir: run, DataDir: filepath.Join(base, "data"), HookScript4: filepath.Join(run, "lease-hook4")},
		StateDir: filepath.Join(base, "state")})
	if err != nil {
		t.Fatal(err)
	}
	conf := []byte(`{"Dhcp4": {}}`)
	ops := []recon.Op{{Kind: "start", Object: "kea-dhcp4", Data: op{family: 4, what: "start", config: conf}}}
	ctx := context.Background()
	if err := s.Check(ctx, ops); err != nil {
		t.Fatal(err)
	}
	// Kea is /bin/true, so the start fails: what the core wrote before it is what is tested.
	if err := s.Apply(ctx, ops); err == nil {
		t.Fatal("a Kea that is /bin/true answered")
	}
	for n, v := range victims {
		b, _ := os.ReadFile(v)
		fi, _ := os.Stat(v)
		if !bytes.Equal(b, []byte("root's own\n")) || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: the link's target was written or given away: %q uid %d mode %04o", n, b, fi.Sys().(*syscall.Stat_t).Uid, fi.Mode().Perm())
		}
	}
	// Positive control: the config is there, a regular file of Kea's user's.
	cp := filepath.Join(run, "kea-dhcp4.conf")
	fi, err := os.Lstat(cp)
	if err != nil || !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Uid != 65534 {
		t.Fatalf("the config: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(cp); !bytes.Equal(b, conf) {
		t.Errorf("the config holds %q", b)
	}
	// The config read back for Actual isn't read through a link Kea's user put there.
	secret := filepath.Join(base, "secret")
	os.WriteFile(secret, []byte("root's secret"), 0o600)
	os.Remove(cp)
	os.Symlink(secret, cp)
	st, err := s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(st.(State).Config[0], []byte("root's secret")) {
		t.Errorf("the config was read through a link")
	}
}
