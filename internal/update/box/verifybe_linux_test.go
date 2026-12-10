//go:build linux

package box

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// verify deep compares a boot environment with the file list of its release, kept when it was
// installed: nothing wrong passes, a changed byte is found only by deep (the control for what the
// shallow check cannot see), an extra file and a missing one are found, and a version installed with
// no list says so and still shows what changed since its image.
func TestVerifyBEAgainstTheKeptFileList(t *testing.T) {
	testenv.NeedChown(t, "the check compares each file's owner with the list's, which is root's")
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{By: "alice", NoReboot: true, Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(r.u.listPath("fw-1.1.0")); err != nil || len(b) == 0 {
		t.Fatalf("no list was kept: %v", err)
	}
	r.sys.beDir = r.u.bem().MountDir

	res, err := r.u.VerifyBE(ctx, "fw-1.1.0", true)
	if err != nil || len(res.Problems) != 0 || res.Listed == 0 || res.NoList != "" {
		t.Fatalf("a good tree: %+v %v", res, err)
	}
	if r.sys.mounts != 1 || r.sys.unmounts != 1 {
		t.Errorf("mounted %d, unmounted %d", r.sys.mounts, r.sys.unmounts)
	}

	// A byte changed, same size: the shallow check cannot see it, deep does.
	init := filepath.Join(r.sys.beDir, "sbin", "init")
	b, _ := os.ReadFile(init)
	b[0] ^= 0xff
	os.WriteFile(init, b, 0o755)
	if res, _ := r.u.VerifyBE(ctx, "fw-1.1.0", false); len(res.Problems) != 0 {
		t.Fatalf("the shallow check found a same-size change: %v", res.Problems)
	}
	res, err = r.u.VerifyBE(ctx, "fw-1.1.0", true)
	if err != nil || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "sbin/init") {
		t.Fatalf("deep: %+v %v", res, err)
	}
	// A file the release does not have, and one it does that is gone.
	os.WriteFile(filepath.Join(r.sys.beDir, "sbin", "extra"), []byte("x"), 0o755)
	os.WriteFile(init, append([]byte{b[0] ^ 0xff}, b[1:]...), 0o755) // put init back
	res, _ = r.u.VerifyBE(ctx, "fw-1.1.0", true)
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "sbin/extra") || !strings.Contains(res.Problems[0], "isn't in the release's file list") {
		t.Fatalf("an extra file: %+v", res)
	}
	os.Remove(filepath.Join(r.sys.beDir, "sbin", "extra"))
	os.Remove(init)
	if res, _ := r.u.VerifyBE(ctx, "fw-1.1.0", true); len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "sbin/init") {
		t.Fatalf("a missing file: %+v", res)
	}

	// The installer's version has no list: said, and the snapshot diff is shown.
	_ = r.z.Snapshot("zroot/ROOT/fw-1.0.0@image")
	r.z.SetDiff("zroot/ROOT/fw-1.0.0@image", "M\t/etc/motd", "+\t/root/new")
	res, err = r.u.VerifyBE(ctx, "fw-1.0.0", true)
	if err != nil || !strings.Contains(res.NoList, "no file list was kept") || len(res.Diff) != 2 || res.Listed != 0 {
		t.Fatalf("no list: %+v %v", res, err)
	}
	if _, err := r.u.VerifyBE(ctx, "fw-9.9.9", true); err == nil {
		t.Error("a boot environment that is not there was verified")
	}
	// A damaged list is an error, never a pass.
	os.WriteFile(r.u.listPath("fw-1.1.0"), []byte("not a list\n"), 0o600)
	if _, err := r.u.VerifyBE(ctx, "fw-1.1.0", true); err == nil {
		t.Error("a damaged list passed")
	}
}
