package dns

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// The config check goes through CheckExec, which in production runs as the resolver's account, and
// not through Exec, which runs as the daemon. Its refusal is Sensitive: the redacted form says that
// the check refused and nothing of what it printed (A-2060). A check that passes is the control.
func TestConfigCheckRunsThroughCheckExecAndIsRedactable(t *testing.T) {
	f := newFakeUnbound()
	dir := t.TempDir()
	var viaCheck, viaExec []string
	refuse := false
	for _, family := range []string{"192.0.2.53", "2001:db8::53"} {
		s := New(Options{Paths: Paths{Dir: dir + "/u"}, ViewDir: dir + "/v",
			Exec: func(ctx context.Context, in []byte, name string, args ...string) ([]byte, error) {
				viaExec = append(viaExec, name)
				return f.exec(ctx, in, name, args...)
			},
			CheckExec: func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
				viaCheck = append(viaCheck, name)
				b, _ := os.ReadFile(args[0])
				if !strings.Contains(string(b), "server:") {
					t.Errorf("the check was not given the config: %q", b)
				}
				if refuse {
					return []byte(args[0] + ": line 3: SECRET-LINE"), errors.New("exit 1")
				}
				return nil, nil
			}, Now: func() time.Time { return tNow }, Neighbours: func() []Neigh { return nil }})
		d, err := s.Desired(dnsEff(t, family))
		if err != nil {
			t.Fatal(err)
		}
		ops := s.Plan(d, nil)
		refuse = false
		if err := s.Check(context.Background(), ops); err != nil {
			t.Fatalf("control: %v", err)
		}
		refuse = true
		err = s.Check(context.Background(), ops)
		if err == nil || !strings.Contains(err.Error(), "SECRET-LINE") || strings.Contains(err.Error(), dir) {
			t.Fatalf("the full refusal: %v", err)
		}
		red := recon.Redact(&recon.StepError{Subsystem: "dns", Step: "check", Err: err})
		if strings.Contains(red.Error(), "SECRET-LINE") || !strings.Contains(red.Error(), "unbound-checkconf refuses the config") {
			t.Errorf("the redacted refusal: %v", red)
		}
		if !strings.Contains(err.Error(), "SECRET-LINE") {
			t.Error("redaction changed the original")
		}
	}
	if len(viaCheck) == 0 || slicesContain(viaExec, "unbound-checkconf") {
		t.Errorf("checkconf ran through Exec: check %v exec %v", viaCheck, viaExec)
	}
	// The files made for the check are gone.
	left, _ := os.ReadDir(dir + "/u")
	for _, e := range left {
		if strings.HasPrefix(e.Name(), "check-") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

func slicesContain(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// Without CheckExec, a test's Exec runs the check, so the older tests are unchanged.
func TestCheckExecDefaultsToExec(t *testing.T) {
	s, _ := unboundRig(t)
	if s.o.CheckExec == nil {
		t.Fatal("no CheckExec")
	}
}
