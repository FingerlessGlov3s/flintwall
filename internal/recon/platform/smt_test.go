package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

const fwPlatform = "/usr/sbin/fw-platform"

// fakeFWPlatform is fw-platform's smt as the core sees it: smt prints the next boot's answer, and
// smt on or off sets it. Each call is recorded. With stuck set, a set is answered and not kept,
// as a property that didn't take would be.
type fakeFWPlatform struct {
	next  string
	stuck bool
	calls []string
	// console is what console-show reports, from the installed defaults until console-set changes it.
	console *fakeConsole
}

func (f *fakeFWPlatform) exec(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if len(args) > 0 && (args[0] == "console-show" || args[0] == "console-set") {
		if f.console == nil {
			f.console = newFakeConsole()
		}
		return f.console.exec(args)
	}
	if name != fwPlatform || len(args) == 0 || args[0] != "smt" || len(args) > 2 {
		return []byte("usage"), errors.New("exit status 1")
	}
	if len(args) == 1 {
		return []byte(f.next + "\n"), nil
	}
	if !f.stuck {
		f.next = args[1]
	}
	return []byte("SMT is " + args[1] + " from the next boot.\n"), nil
}

func settings(t *testing.T, smt string) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.Console, &system.Resource, &system.Settings})
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	if smt != "" {
		val, err := reg.Object(system.SettingsPath).Field("smt").Type.Normalize(smt == "on")
		if err != nil {
			t.Fatal(err)
		}
		b.Put(system.SettingsPath, schema.NewRow(schema.SingletonID, "").With("smt", val))
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

// pass is one pass of the reconciler: desired, actual, plan, check and apply.
func pass(t *testing.T, s *Subsystem, e *schema.Effective) ([]recon.Op, error) {
	t.Helper()
	ctx := context.Background()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(d, a)
	if err := s.Check(ctx, ops); err != nil {
		return ops, err
	}
	return ops, s.Apply(ctx, ops)
}

// smt reaches fw-platform as smt off and smt on, only when the next boot's answer differs, and
// verify reads it back from fw-platform. The control for verify: a set that doesn't take is drift.
func TestSMTPlanAndApply(t *testing.T) {
	fw := &fakeFWPlatform{next: "on"}
	s := New(Options{FWPlatform: fwPlatform, Exec: fw.exec, Sys: sysTTY(t)})
	ctx := context.Background()
	read, set := fwPlatform+" smt", fwPlatform+" smt "
	show := fwPlatform + " console-show" // every pass reads the consoles back as well
	for _, c := range []struct {
		smt   string
		calls []string
	}{
		{"", []string{read, show}}, // the default, on, and on already: read, and nothing set
		{"off", []string{read, show, set + "off"}},
		{"off", []string{read, show}},
		{"on", []string{read, show, set + "on"}},
	} {
		fw.calls = nil
		e := settings(t, c.smt)
		if _, err := pass(t, s, e); err != nil {
			t.Fatalf("smt=%q: %v", c.smt, err)
		}
		if strings.Join(fw.calls, "|") != strings.Join(c.calls, "|") {
			t.Errorf("smt=%q: ran %q, want %q", c.smt, fw.calls, c.calls)
		}
		want := c.smt
		if want == "" {
			want = "on"
		}
		if fw.next != want {
			t.Errorf("smt=%q: the next boot has %s", c.smt, fw.next)
		}
		d, _ := s.Desired(e)
		if drift := s.Verify(ctx, d); len(drift) != 0 {
			t.Errorf("smt=%q: drift after apply: %v", c.smt, drift)
		}
		a, _ := s.Actual(ctx)
		if ops := s.Plan(d, a); len(ops) != 0 {
			t.Errorf("smt=%q: a second pass plans %v", c.smt, ops)
		}
	}
	// A full apply, with no actual, sets it anyway: fw-platform leaves a right answer alone.
	d, _ := s.Desired(settings(t, "on"))
	if ops := s.Plan(d, nil); len(ops) != 2 || ops[0].Data != (smtOp{Want: "on"}) || ops[1].Object != "console-boot" {
		t.Errorf("a full apply plans %v", ops)
	}
	fw.stuck = true
	d, _ = s.Desired(settings(t, "off"))
	if err := s.Apply(ctx, s.Plan(d, State{SMT: "on"})); err != nil {
		t.Fatal(err)
	}
	if drift := s.Verify(ctx, d); len(drift) != 1 || drift[0].Want != "off" || drift[0].Got != "on" {
		t.Errorf("a set that didn't take: %v", drift)
	}
	// fw-platform failing, or saying something other than on or off, is an error, not a guess.
	for _, f := range []func(context.Context, string, ...string) ([]byte, error){
		func(context.Context, string, ...string) ([]byte, error) { return []byte("maybe\n"), nil },
		func(context.Context, string, ...string) ([]byte, error) {
			return []byte("no property"), errors.New("exit status 1")
		},
	} {
		if _, err := New(Options{FWPlatform: fwPlatform, Exec: f}).Actual(ctx); err == nil {
			t.Error("a bad answer from fw-platform was taken")
		}
	}
}

// With no fw-platform, smt=no is refused, E-SETTINGS-1, rather than accepted and never done
// (A-31), and nothing runs. The controls: the default and smt=yes refuse nothing with no
// fw-platform, and smt=no is taken with one.
func TestSMTRefusedWithoutFWPlatform(t *testing.T) {
	ran := 0
	none := New(Options{Exec: func(context.Context, string, ...string) ([]byte, error) { ran++; return nil, nil }})
	ctx := context.Background()
	d, _ := none.Desired(settings(t, "off"))
	a, _ := none.Actual(ctx)
	ops := none.Plan(d, a)
	// Check is where a commit is refused, before anything changes.
	err := none.Check(ctx, ops)
	var prob *schema.Problem
	if !errors.As(err, &prob) || prob.Code != "E-SETTINGS-1" || prob.Path != system.SettingsPath || prob.Field != "smt" || len(ops) != 1 {
		t.Errorf("smt=no with no fw-platform: ops %v, check %v", ops, err)
	}
	// Apply refuses too, for a reconcile that doesn't check first.
	if err := none.Apply(ctx, ops); !errors.As(err, &prob) || prob.Code != "E-SETTINGS-1" {
		t.Errorf("apply did smt=no with no fw-platform: %v", err)
	}
	for _, smt := range []string{"", "on"} {
		if ops, err := pass(t, none, settings(t, smt)); err != nil || len(ops) != 0 {
			t.Errorf("smt=%q with no fw-platform: ops %v, err %v", smt, ops, err)
		}
	}
	if ran != 0 {
		t.Errorf("ran a program %d times with no fw-platform", ran)
	}
	fw := &fakeFWPlatform{next: "on"}
	with := New(Options{FWPlatform: fwPlatform, Exec: fw.exec, Sys: sysTTY(t)})
	if ops, err := pass(t, with, settings(t, "off")); err != nil || len(ops) != 1 || fw.next != "off" {
		t.Errorf("smt=no with fw-platform: ops %v, err %v, next boot %s", ops, err, fw.next)
	}
}

// /system/settings' status reads the kernel's SMT files and fw-platform, as each case here has
// them, with the answers written by hand.
func TestSettingsStatus(t *testing.T) {
	ctx := context.Background()
	sysWith := func(active, control string) string {
		dir := t.TempDir()
		smt := filepath.Join(dir, "devices", "system", "cpu", "smt")
		if err := os.MkdirAll(smt, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(smt, "active"), []byte(active+"\n"), 0o644)
		os.WriteFile(filepath.Join(smt, "control"), []byte(control+"\n"), 0o644)
		return dir
	}
	row := settings(t, "").Rows(system.SettingsPath)[0]
	for _, c := range []struct {
		name, sys, next string
		active          any
		control, want   string
	}{
		{"on", sysWith("1", "on"), "on", true, "on", "on"},
		{"off, and off at the next boot", sysWith("0", "off"), "off", false, "off", "off"},
		{"off now, on at the next boot", sysWith("0", "off"), "on", false, "off", "on"},
		{"forced off", sysWith("0", "forceoff"), "off", false, "forceoff", "off"},
		{"no fw-platform", sysWith("0", "notsupported"), "", false, "notsupported", ""},
		{"no SMT files", t.TempDir(), "on", nil, "", "on"}, // the kernel says nothing, and nothing is made up
	} {
		o := Options{Sys: c.sys}
		if c.next != "" {
			fw := &fakeFWPlatform{next: c.next}
			o.FWPlatform, o.Exec = fwPlatform, fw.exec
		}
		s := New(o)
		if !strings.Contains(strings.Join(s.StatusPaths(), " "), system.SettingsPath) {
			t.Fatal("no status source for /system/settings")
		}
		st, err := s.Status(ctx, row)
		if err != nil {
			t.Fatal(err)
		}
		if st["smt-active"] != c.active || st["smt-control"] != c.control || st["smt-next-boot"] != c.want {
			t.Errorf("%s: got %v", c.name, st)
		}
	}
}
