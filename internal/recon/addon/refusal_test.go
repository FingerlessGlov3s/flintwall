package addon_test

import (
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
)

// refusal is what the engine answers an action with: its kind, and the first problem's code and field.
func refusal(err error) (commit.ErrorKind, string, string) {
	var ce *commit.Error
	if !errors.As(err, &ce) || len(ce.Problems) == 0 {
		return -1, "", ""
	}
	return ce.Kind, ce.Problems[0].Code, ce.Problems[0].Field
}

// A caller's wrong argument is a 400 that names it, the box's state a 409: the engine tells them
// from a fault of the box, which is a 500.
func TestActionRefusalsAreTyped(t *testing.T) {
	e := setup(t)
	for _, c := range []struct {
		what string
		name string
		args F
		kind commit.ErrorKind
		code string
		arg  string
	}{
		{"a file that was never uploaded", "install", F{"file": "nothing.fwa"}, commit.ErrInvalid, "E-ADDON-6", "file"},
		{"an approval that is not the package's", "install", F{"file": "demo.fwa", "approve": strings.Repeat("0", 64)}, commit.ErrInvalid, "E-ADDON-7", "approve"},
		{"an addon that is not installed", "uninstall", F{"name": "nope"}, commit.ErrInvalid, "E-ADDON-10", "name"},
	} {
		_, err := e.action(t, "", c.name, c.args)
		if k, code, arg := refusal(err); k != c.kind || code != c.code || arg != c.arg {
			t.Errorf("%s: %v (%v %q %q)", c.what, err, k, code, arg)
		}
	}
	// Control: the same install, right, is not refused; and what is installed is refused on its
	// config as the box's state.
	out, err := e.action(t, "", "install", F{"file": "demo.fwa"})
	if err != nil {
		t.Fatalf("a valid install: %v", err)
	}
	if _, err := e.action(t, "", "install", F{"file": "demo.fwa", "approve": out["approval-hash"]}); err != nil {
		t.Fatal(err)
	}
	c := e.b.Candidate(e.a)
	e.b.Add(e.a, c, system.AddonPath, F{"name": "demo"})
	e.b.MustApply(e.a, c)
	_, err = e.action(t, "", "uninstall", F{"name": "demo"})
	if k, code, _ := refusal(err); k != commit.ErrConflict || code != "E-ADDON-11" {
		t.Errorf("an uninstall with its row: %v", err)
	}
}

// An install and an uninstall say how far they are.
func TestInstallReportsProgress(t *testing.T) {
	e := setup(t)
	var seen []recon.ActionProgress
	ctx := recon.WithReport(bg, func(p recon.ActionProgress) { seen = append(seen, p) })
	out, err := e.b.Engine.RunAction(ctx, e.a, system.AddonPath, "", "install", F{"file": "demo.fwa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.b.Engine.RunAction(ctx, e.a, system.AddonPath, "", "install", F{"file": "demo.fwa", "approve": out["approval-hash"]}); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 || seen[len(seen)-1].Done != 3 || seen[len(seen)-1].Total != 3 {
		t.Errorf("progress %+v", seen)
	}
	if _, err := e.b.Engine.RunAction(bg, e.a, system.AddonPath, "", "uninstall", F{"name": "demo"}); err != nil {
		t.Errorf("control, with nobody listening: %v", err)
	}
}
