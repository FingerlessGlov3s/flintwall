package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/update"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A failed action exits non-zero. /system/update check printed "failed: E-UPDATE-INDEX-FETCH" and
// exited 0 on the lab (found there); the control is the same command with a check that passes, which
// exits 0. fw-update is a stand-in that answers as the real one does: a result, and an exit status.
func TestFailedUpdateActionsExitNonZero(t *testing.T) {
	failing := true
	fw := func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		switch args[0] {
		case "check":
			if failing {
				return []byte(`{"code":"E-UPDATE-INDEX-FETCH","error":"no source gave a usable index"}`), []byte("E-UPDATE-INDEX-FETCH"), errors.New("exit status 1")
			}
			return []byte(`{"ok":true,"channel":"testing"}`), nil, nil
		case "status":
			return []byte(`{"version":"1.0.0","state":"idle","boot-environments":[]}`), nil, nil
		case "verify":
			return nil, []byte("E-UPDATE-SIG: not signed by a trusted key"), errors.New("exit status 1")
		}
		return nil, nil, errors.New("unexpected " + args[0])
	}
	sub := update.New(update.Options{FWUpdate: "fw-update", Dir: t.TempDir(), Staging: t.TempDir(), Exec: fw})
	stub := func(path string) *schema.Object {
		return &schema.Object{Path: path, Title: "Stub", Kind: schema.Collection, Key: "name", Help: "x",
			Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Impact: schema.Live, Help: "x"}}}
	}
	objs := append(system.UpdateObjects(), stub(system.BackupTargetPath), stub("/routing/check"), stub("/system/certificate"))
	f := newFixtureWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{sub}})
	s := f.session()
	s.ok("/system/update set source=https://updates.example.net/flintwall")
	s.ok("/commit message=source")

	code, msg := s.code("/system/update check")
	if code == ExitOK || !strings.Contains(msg, "E-UPDATE-INDEX-FETCH") {
		t.Errorf("a failed check: exit %d %q", code, msg)
	}
	// Another update action that fails: a staged file that isn't one.
	if code, msg := s.code("/system/update verify file=missing.fwi"); code == ExitOK {
		t.Errorf("a failed verify: exit %d %q", code, msg)
	}
	// And install of a file that is not staged, cancel with nothing to cancel, keep with no trial.
	for _, line := range []string{"/system/update install file=missing.fwi", "/system/update cancel", "/system/update keep", "/system/update revert", "/system/update retry"} {
		if code, msg := s.code(line); code == ExitOK {
			t.Errorf("%s exited 0: %q", line, msg)
		}
	}
	// Control: a check that passes exits 0.
	failing = false
	if code, msg := s.code("/system/update check"); code != ExitOK {
		t.Errorf("a passing check: exit %d %q", code, msg)
	}
}
