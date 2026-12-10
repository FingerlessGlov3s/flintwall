package box

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
)

// The release's boot menu is hashed against its manifest when
// the release is installed, and it was then read again by path when the trial was armed and when
// it was committed, with no second check. What is written to every ESP is the bytes whose hash the
// manifest names, or nothing.
func TestBootMenuIsCheckedAgainWhenArmedAndCommitted(t *testing.T) {
	menu := fakePE("menu from the release")
	evil := fakePE("a menu someone swapped in")
	stagedMenu := func(r *rig) string { return filepath.Join(r.u.P.Staging, "fw-1.1.0", "zfsbootmenu.efi") }
	trialBytes := func(r *rig) []byte {
		b, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
		return b
	}

	// Positive control: untouched, the release's menu goes to the ESP at arm time.
	r := newRig(t)
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{zbm: menu}), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Arm(context.Background(), Options{NoReboot: true}); err != nil {
		t.Fatalf("an untouched menu was refused: %v", err)
	}
	if line, err := efi.Cmdline(trialBytes(r)); err != nil || line == "" {
		t.Fatalf("trial menu: %q %v", line, err)
	}

	// Swapped between prepare and arm: arming is refused and no ESP holds the swapped bytes.
	r = newRig(t)
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{zbm: menu}), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedMenu(r), evil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Arm(context.Background(), Options{NoReboot: true}); err == nil {
		t.Error("a boot menu that no longer matches its manifest was armed")
	}
	if bytes.Contains(trialBytes(r), []byte("someone swapped")) {
		t.Error("the swapped menu reached TRIAL.EFI")
	}
	if r.fw.B.Next != "" {
		t.Errorf("BootNext set to %q for a refused arm", r.fw.B.Next)
	}

	// Swapped after arm, before the commit: the commit's menu write refuses it, and the normal menu
	// stays as it was.
	r = newRig(t)
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{zbm: menu}), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Arm(context.Background(), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.MenuFile)))
	p, err := r.u.loadPrepared()
	if err != nil || p == nil {
		t.Fatalf("prepared: %v", err)
	}
	if err := os.WriteFile(stagedMenu(r), evil, 0o600); err != nil {
		t.Fatal(err)
	}
	trialBefore, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
	if bytes.Equal(trialBefore, before) {
		t.Fatal("the trial menu is already the normal one, so this can't show it being reset")
	}
	if err := r.u.resetTrialMenus(p.ZBM, p.ZBMSHA256); err == nil {
		t.Error("the commit wrote a menu that no longer matches its manifest")
	}
	after, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.MenuFile)))
	if !bytes.Equal(before, after) {
		t.Error("the normal menu changed")
	}
	// The failed menu doesn't stop TRIAL.EFI being put back to the normal menu.
	if trialAfter, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile))); !bytes.Equal(trialAfter, before) {
		t.Error("a menu that failed its check left TRIAL.EFI with the trial's command line")
	}
	// Control for the same call: the right bytes are written.
	if err := os.WriteFile(stagedMenu(r), menu, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.u.resetTrialMenus(p.ZBM, p.ZBMSHA256); err != nil {
		t.Errorf("the right menu was refused: %v", err)
	}
}

// A retry carries the release's boot menu, as the first install of it did; a release with none
// carries none (control).
func TestRetryCarriesTheReleasesBootMenu(t *testing.T) {
	for _, withMenu := range []bool{true, false} {
		r := newRig(t)
		ctx := context.Background()
		o := relOpts{}
		if withMenu {
			o.zbm = fakePE("menu from the release")
		}
		if _, err := r.u.Install(ctx, r.releaseWith(t, "1.1.0", 2, o), Options{NoReboot: true}); err != nil {
			t.Fatal(err)
		}
		r.boot("fw-1.1.0", r.fw.Boot())
		_ = r.u.bem().SetState("fw-1.1.0", bootenv.Failed, "the core never answered")
		r.fw.AddToOrder = true
		r.boot("fw-1.0.0", r.fw.Boot())
		_, _ = r.u.BootReport(ctx)
		if err := r.u.Retry(ctx, "fw-1.1.0", Options{NoReboot: true}, nil); err != nil {
			t.Fatal(err)
		}
		p, err := r.u.loadPrepared()
		if err != nil || p == nil {
			t.Fatalf("prepared: %v", err)
		}
		if withMenu && (p.ZBM == "" || p.ZBMSHA256 == "") {
			t.Errorf("the retry left the release's boot menu out: %+v", p)
		}
		if !withMenu && (p.ZBM != "" || p.ZBMSHA256 != "") {
			t.Errorf("a release with no menu got one: %+v", p)
		}
	}
}
