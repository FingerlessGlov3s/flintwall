//go:build linux

package identity

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// TestRealHostnameInANamespace exercises the real sethostname in a private UTS
// namespace, so the machine running it keeps its own name. It re-runs this test binary
// inside the namespace. It needs root, and skips without.
func TestRealHostnameInANamespace(t *testing.T) {
	testenv.NeedRoot(t, "for a UTS namespace")
	outer, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("FLINTWALL_IN_UTS") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRealHostnameInANamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_IN_UTS=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUTS}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.Hostname()
		if err != nil {
			t.Fatal(err)
		}
		if after != outer {
			t.Fatalf("the test changed the real machine's name, from %q to %q", outer, after)
		}
		return
	}

	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "hostname")
	s := New(OS{}, file)
	d, err := s.Desired(effectiveNamed(t, "flintwall-test"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
		t.Fatal(err)
	}
	got, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if got != "flintwall-test" {
		t.Fatalf("the kernel says %q", got)
	}
	if drift := s.Verify(ctx, d); len(drift) != 0 {
		t.Fatalf("%+v", drift)
	}
}
