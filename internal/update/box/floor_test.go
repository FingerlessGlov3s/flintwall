package box

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/release"
)

// The : whoever can write the staged file swaps its payload for another, signed
// by nobody, between the check and the extraction. Here the swap happens in preflight, the widest
// part of the window. What's installed must be what was checked.
func TestSwapAfterTheCheckIsNotInstalled(t *testing.T) {
	r := newRig(t)
	good := make([]byte, 64<<10)
	_, _ = rand.Read(good) // doesn't compress, so the payload is bigger than the swapped one
	path := r.releaseWith(t, "1.1.0", 2, relOpts{init: good})
	evil, _ := payloadOf(t, []byte("evil"), nil)
	swapped := false
	r.sys.onFacts = func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		st, _ := f.Stat()
		pad := make([]byte, st.Size()-release.PayloadOffset)
		copy(pad, evil)
		if _, err := f.WriteAt(pad, release.PayloadOffset); err != nil {
			t.Fatal(err)
		}
		swapped = true
	}
	if _, err := r.u.Install(context.Background(), path, Options{NoReboot: true}); err != nil {
		t.Fatalf("install: %v", err)
	}
	// The control: the swap really happened, and the file on disk no longer passes.
	if !swapped {
		t.Fatal("the swap didn't run, so this test proves nothing")
	}
	if _, _, err := r.u.Verify(path); release.Code(err) != release.ErrPayload {
		t.Fatalf("the swapped file still verifies: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(r.u.bem().MountDir, "sbin", "init"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, good) {
		t.Errorf("installed %d bytes starting %q, not the %d checked", len(got), got[:min(len(got), 8)], len(good))
	}
}

// Verify leaves nothing named behind: its copy goes with Close, so a refused or checked file
// doesn't fill the staging dataset.
func TestVerifyLeavesNoCopy(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 2)
	before, _ := os.ReadDir(r.u.P.Staging)
	_, f, err := r.u.Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	after, _ := os.ReadDir(r.u.P.Staging)
	if len(after) != len(before) {
		t.Errorf("staging had %d entries and now has %d", len(before), len(after))
	}
	// A directory isn't a release, and is refused before anything is copied.
	if _, _, err := r.u.Verify(r.u.P.Staging); err == nil || !strings.Contains(err.Error(), "isn't a regular file") {
		t.Errorf("a directory: %v", err)
	}
}

type fakeConsole struct {
	asked int
	err   error
}

func (c *fakeConsole) Confirm(string) (string, error) {
	c.asked++
	return "/dev/ttyS0", c.err
}

func refusedFor(err error, code string) bool {
	var ref *Refusal
	return errors.As(err, &ref) && len(ref.Blocking) == 1 && ref.Blocking[0].Code == code
}

// A-810, end to end on fakes: a committed floor refuses older releases, an ordinary downgrade at
// or above it goes ahead, and only the console's confirmation goes below it, recorded and raised.
func TestSecurityFloorOnABox(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	// The first image carries no floor: an older release than the running one is an ordinary
	// downgrade, and goes ahead.
	if _, err := r.u.Install(ctx, r.release(t, "0.9.0", 1), Options{NoReboot: true, Check: true}); err != nil {
		t.Fatalf("no floor yet, a downgrade: %v", err)
	}
	_ = os.WriteFile(filepath.Join(r.u.P.State, floorFile), []byte("1.0.5\n"), 0o600)
	older := r.release(t, "1.0.4", 9)
	// Refused, though its counter is higher than anything installed: the counter decides nothing.
	if _, err := r.u.Install(ctx, older, Options{NoReboot: true, Check: true}); !refusedFor(err, "E-UPDATE-FLOOR") {
		t.Fatalf("below the floor: %v", err)
	}
	// The positive control: a release at the floor, with a lower counter, goes ahead.
	if _, err := r.u.Install(ctx, r.release(t, "1.0.5", 0), Options{NoReboot: true, Check: true}); err != nil {
		t.Fatalf("at the floor: %v", err)
	}
	// -below-floor with no console to confirm it: refused, nothing recorded.
	if _, err := r.u.Install(ctx, older, Options{NoReboot: true, Check: true, BelowFloor: true}); !errors.Is(err, ErrNoConsole) {
		t.Fatalf("no console: %v", err)
	}
	// A console that didn't confirm: refused.
	c := &fakeConsole{err: ErrNoConsole}
	r.u.Console = c
	if _, err := r.u.Install(ctx, older, Options{NoReboot: true, Check: true, BelowFloor: true}); !errors.Is(err, ErrNoConsole) || c.asked != 1 {
		t.Fatalf("not confirmed: %v, asked %d", err, c.asked)
	}
	if o, _ := r.u.P.Overrides(); len(o) != 0 {
		t.Fatalf("recorded without a confirmation: %+v", o)
	}
	// Confirmed: it goes ahead, recorded and raised.
	c.err = nil
	rows, err := r.u.Install(ctx, older, Options{NoReboot: true, Check: true, BelowFloor: true, By: "admin"})
	if err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	if !strings.Contains(names(rows), "security-floor:warn") {
		t.Errorf("rows: %s", names(rows))
	}
	o, _ := r.u.P.Overrides()
	if len(o) != 1 || o[0].Version != "1.0.4" || o[0].Floor != "1.0.5" || o[0].Console != "/dev/ttyS0" || o[0].By != "admin" || o[0].What != "install check" {
		t.Errorf("record: %+v", o)
	}
	if a, _ := r.u.P.Alarms(); len(a) != 1 || a[0].Kind != "update-below-floor" {
		t.Errorf("alarms: %+v", a)
	}
	// A release at the floor never asks the console, even with -below-floor.
	if _, err := r.u.Install(ctx, r.release(t, "1.0.6", 0), Options{NoReboot: true, Check: true, BelowFloor: true}); err != nil || c.asked != 2 {
		t.Errorf("not below: %v, asked %d", err, c.asked)
	}
	if f, _ := r.u.P.Floor(); f != "1.0.5" {
		t.Errorf("the floor moved to %q", f)
	}
}

func names(rows []preflight.Row) string {
	var s []string
	for _, r := range rows {
		s = append(s, r.Name+":"+r.Status)
	}
	return strings.Join(s, " ")
}

// A floor that can't be read refuses every install, rather than counting as none.
func TestDamagedFloorFailsClosed(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	path := r.release(t, "1.1.0", 2)
	// The control: the same install with a good floor passes.
	_ = os.WriteFile(filepath.Join(r.u.P.State, floorFile), []byte("1.0.0\n"), 0o600)
	if _, err := r.u.Install(ctx, path, Options{NoReboot: true, Check: true}); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, bad := range []string{"one point two\n", "\n", "1.2"} {
		_ = os.WriteFile(filepath.Join(r.u.P.State, floorFile), []byte(bad), 0o600)
		if _, err := r.u.Install(ctx, path, Options{NoReboot: true, Check: true}); !refusedFor(err, "E-UPDATE-FLOOR") {
			t.Errorf("floor file %q: %v", bad, err)
		}
		if err := r.u.P.RaiseFloor("2.0.0"); err == nil {
			t.Errorf("floor file %q was overwritten, not reported", bad)
		}
	}
}

// Activating a retained version below the floor is going below it too. The control is the same
// activation once the console confirms it.
func TestActivateBelowTheFloor(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.1.0", severity: "security"}), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != "commit" {
		t.Fatalf("%+v %v", d, err)
	}
	if f, _ := r.u.P.Floor(); f != "1.1.0" {
		t.Fatalf("floor %q", f)
	}
	for _, viaTrial := range []bool{false, true} {
		if err := r.u.Activate(ctx, "fw-1.0.0", viaTrial, Options{NoReboot: true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-FLOOR") {
			t.Errorf("trial %v: %v", viaTrial, err)
		}
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.1.0") {
		t.Fatalf("a refused activation moved bootfs to %s", b)
	}
	r.u.Console = &fakeConsole{}
	if err := r.u.Activate(ctx, "fw-1.0.0", false, Options{BelowFloor: true}); err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.0.0") {
		t.Errorf("bootfs %s", b)
	}
	// Booted, 1.0.0's own image carries no floor: the floor stays.
	r.boot("fw-1.0.0", "0001")
	_, _ = r.u.BootReport(ctx)
	if f, _ := r.u.P.Floor(); f != "1.1.0" {
		t.Errorf("after going back, the floor is %q", f)
	}
	if o, _ := r.u.P.Overrides(); len(o) != 1 || o[0].What != "activate" {
		t.Errorf("record: %+v", o)
	}
}

// Every boot raises the floor to the running image's own, so a box installed from an image has
// that image's floor before any update. A trial's boot doesn't: its floor comes with the commit.
func TestBootSeedsTheFloor(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	_ = os.WriteFile(r.u.P.Manifest, []byte("version=1.0.0\nalpine=v3.24\nsecurity-floor=1.0.0\n"), 0o644)
	_, _ = r.u.BootReport(ctx)
	if f, err := r.u.P.Floor(); f != "1.0.0" || err != nil {
		t.Fatalf("seeded %q %v", f, err)
	}
	// A pending boot environment's boot leaves it.
	_ = r.z.Set(bootenv.Dataset("fw-1.0.0"), map[string]string{bootenv.PropTrial: bootenv.Pending})
	_ = os.WriteFile(r.u.P.Manifest, []byte("version=1.2.0\nsecurity-floor=1.2.0\n"), 0o644)
	_, _ = r.u.BootReport(ctx)
	if f, _ := r.u.P.Floor(); f != "1.0.0" {
		t.Errorf("a pending boot raised the floor to %q", f)
	}
	// An image with no floor, or a lower one, never lowers it.
	_ = r.z.Set(bootenv.Dataset("fw-1.0.0"), map[string]string{bootenv.PropTrial: bootenv.Committed})
	for _, m := range []string{"version=0.9.0\n", "version=0.9.0\nsecurity-floor=0.9.0\n"} {
		_ = os.WriteFile(r.u.P.Manifest, []byte(m), 0o644)
		_, _ = r.u.BootReport(ctx)
		if f, _ := r.u.P.Floor(); f != "1.0.0" {
			t.Errorf("%q lowered the floor to %q", m, f)
		}
	}
}

// Activating a retained version must not overwrite the record of a different prepared
// one, and a version that was prepared but never booted is armed, not activated.
func TestActivateRefusesWhileAnotherIsPrepared(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != "commit" {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := r.u.Install(ctx, r.release(t, "1.2.0", 3), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	for _, viaTrial := range []bool{false, true} {
		err := r.u.Activate(ctx, "fw-1.0.0", viaTrial, Options{NoReboot: true})
		if err == nil || !strings.Contains(err.Error(), "prepared") {
			t.Errorf("viaTrial %v: activation while another version is prepared: %v", viaTrial, err)
		}
	}
	if p, _ := r.u.loadPrepared(); p == nil || p.BE != "fw-1.2.0" {
		t.Errorf("prepared record was changed: %+v", p)
	}
	// The prepared one itself is armed, not activated.
	if err := r.u.Activate(ctx, "fw-1.2.0", false, Options{NoReboot: true}); err == nil || !strings.Contains(err.Error(), "arm") {
		t.Errorf("activating a prepared version: %v", err)
	}
	// Control: once the prepared one is dropped, the activation goes through.
	if err := r.u.savePrepared(nil); err != nil {
		t.Fatal(err)
	}
	_ = r.u.bem().SetState("fw-1.2.0", bootenv.Failed, "dropped in the test")
	if err := r.u.Activate(ctx, "fw-1.0.0", false, Options{NoReboot: true}); err != nil {
		t.Errorf("control: %v", err)
	}
}
