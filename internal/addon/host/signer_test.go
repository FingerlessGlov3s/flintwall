package host

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/update/sign"
)

// pkgBy is e.pkg signed by key, or unsigned with key nil, read with allow-unsigned on.
func (e *env) pkgBy(version, caps string, key *sign.SecretKey, extra string) *pkg.Package {
	e.t.Helper()
	return e.pkgFrom("flintwall", version, caps, key, extra)
}

// pkgFrom is pkgBy for a named publisher.
func (e *env) pkgFrom(publisher, version, caps string, key *sign.SecretKey, extra string) *pkg.Package {
	e.t.Helper()
	j := strings.NewReplacer("VER", version, "CAPS", caps, `"publisher":"flintwall"`, `"publisher":"`+publisher+`"`).Replace(mf)
	m, err := manifest.Parse([]byte(j))
	if err != nil {
		e.t.Fatal(err)
	}
	files := map[string]pkg.File{"manifest.json": {Data: []byte(j), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}
	if extra != "" {
		files["README"] = pkg.File{Data: []byte(extra), Mode: 0o644}
	}
	b, err := pkg.Pack(m, files, key)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: e.trust, AllowUnsigned: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// S-6 (A-797): an upgrade asking for nothing new still needs approval when its signer changed, to
// another trusted key, to unsigned, or from unsigned; the control is the same signer's, which
// needs none. An approval is for one package: another with the same list isn't installed by it.
func TestUpgradeBySomeoneElseNeedsApproval(t *testing.T) {
	e := newEnv(t)
	k2, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	e.trust.Keys = append(e.trust.Keys, pkg.TrustedKey{Key: k2.Public(), Project: true})
	h := e.open()
	caps := `{"network":{"ping":true}}`
	v1 := e.pkgBy("1.0.0", caps, &e.key, "")
	pv, _ := h.Install(v1, "", "")
	if _, err := h.Install(v1, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}

	for i, c := range []struct {
		name string
		key  *sign.SecretKey
	}{{"unsigned", nil}} {
		p := e.pkgBy("1.1."+string(rune('0'+i)), caps, c.key, "")
		pv, err := h.Upgrade(p, "", false, "")
		if err != nil || !pv.NeedsApproval || !strings.Contains(strings.Join(pv.Warnings, " "), "change of signer") {
			t.Fatalf("%s: %v %+v", c.name, err, pv)
		}
		if r, _ := h.Get("demo"); r.Version != "1.0.0" {
			t.Fatalf("%s: installed with no approval", c.name)
		}
	}

	// The control: the same signer, the same list, installs at once.
	same := e.pkgBy("1.2.0", caps, &e.key, "")
	if pv, err := h.Upgrade(same, "", false, ""); err != nil || pv.NeedsApproval {
		t.Fatalf("the control, the same signer: %v %+v", err, pv)
	}
	if err := h.Settle("demo"); err != nil {
		t.Fatal(err)
	}

	// Unsigned now, approved; then back to signed is a change too.
	un := e.pkgBy("1.3.0", caps, nil, "")
	pv, _ = h.Upgrade(un, "", false, "")
	if _, err := h.Upgrade(un, pv.Hash, false, ""); err != nil {
		t.Fatal(err)
	}
	h.Settle("demo")
	signed := e.pkgBy("1.4.0", caps, &e.key, "")
	if pv, err := h.Upgrade(signed, "", false, ""); err != nil || !pv.NeedsApproval {
		t.Fatalf("from unsigned to signed: %v %+v", err, pv)
	}

	// The same list, another package: the approval of one doesn't install the other.
	a := e.pkgBy("1.4.0", caps, &k2, "")
	b := e.pkgBy("1.4.0", caps, &k2, "a different file")
	pva, _ := h.Upgrade(a, "", false, "")
	if _, err := h.Upgrade(b, pva.Hash, false, ""); !errors.Is(err, ErrApproval) {
		t.Fatalf("an approval for one package installed another with the same list: %v", err)
	}
	if _, err := h.Upgrade(a, pva.Hash, false, ""); err != nil {
		t.Fatalf("the control, the package approved: %v", err)
	}
}

// A-1120: data kept after an uninstall belongs to its publisher and signer. An unsigned
// package under the name of a signed one's kept data is warned about and refused unless replace-data
// is given, and then the old data is destroyed, not handed over. A new key from the same publisher
// is a rotation, not this (TestReinstallWithRotatedKeyKeepsDataAfterAck). The control is the same
// signer reinstalling, which keeps its data without being asked.
func TestReinstallByAnotherSignerReplacesKeptData(t *testing.T) {
	e := newEnv(t)
	k2, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	e.trust.Keys = append(e.trust.Keys, pkg.TrustedKey{Key: k2.Public(), Project: true})
	caps := `{}`
	data := "zroot/data/addon/demo"
	install := func(h *Host, p *pkg.Package, replace bool) (Preview, error) {
		pv, err := h.InstallReplacing(p, "", "", replace)
		if err != nil {
			t.Fatal(err)
		}
		return h.InstallReplacing(p, pv.Hash, "", replace)
	}
	h := e.open()
	if _, err := install(h, e.pkgBy("1.0.0", caps, &e.key, ""), false); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.zfs.Mountpoint(data), "secret"), []byte("token"), 0o600)
	if err := h.Uninstall("demo", false, false); err != nil {
		t.Fatal(err)
	}

	// Control: the same signer gets its data back, with no warning and no flag.
	pv, err := install(h, e.pkgBy("1.0.0", caps, &e.key, ""), false)
	if err != nil || pv.ReplacesData || len(pv.Warnings) != 0 {
		t.Fatalf("same signer: %v %+v", err, pv)
	}
	if _, err := os.ReadFile(filepath.Join(e.zfs.Mountpoint(data), "secret")); err != nil {
		t.Fatalf("same signer lost its data: %v", err)
	}
	h.Uninstall("demo", false, false)

	// The record survives a restart of the core.
	h = e.open()
	for _, c := range []struct {
		name string
		key  *sign.SecretKey
	}{{"unsigned", nil}} {
		p := e.pkgBy("1.0.0", caps, c.key, "")
		pv, err := h.InstallReplacing(p, "", "", false)
		if err != nil || !pv.ReplacesData || len(pv.Warnings) == 0 || !strings.Contains(strings.Join(pv.Warnings, " "), "replaces another addon") {
			t.Fatalf("%s preview: %v %+v", c.name, err, pv)
		}
		if _, err := h.InstallReplacing(p, pv.Hash, "", false); !errors.Is(err, ErrReplaceData) {
			t.Fatalf("%s, approved but not told to replace: %v", c.name, err)
		}
		if len(h.Installed()) != 0 {
			t.Fatalf("%s: a refused install left a record", c.name)
		}
		if _, err := os.ReadFile(filepath.Join(e.zfs.Mountpoint(data), "secret")); err != nil {
			t.Fatalf("%s: a refused install touched the data: %v", c.name, err)
		}
	}
	p := e.pkgBy("1.0.0", caps, nil, "")
	if _, err := install(h, p, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(e.zfs.Mountpoint(data), "secret")); err == nil {
		t.Fatal("the other signer's data was handed over")
	}
	// Now its own: uninstalled and reinstalled by the same key, nothing to ask.
	h.Uninstall("demo", false, false)
	if pv, err := h.InstallReplacing(p, "", "", false); err != nil || pv.ReplacesData {
		t.Fatalf("its own data after a replace: %v %+v", err, pv)
	}
}

// Data kept before this was tracked (a dataset with no record of whose it was) counts as
// someone else's, and a purge leaves nothing to warn about.
func TestKeptDataWithNoRecordAsksAndPurgeClears(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	e.zfs.Create("zroot/data/addon/demo", nil)
	p := e.pkg("1.0.0", `{}`)
	if pv, _ := h.InstallReplacing(p, "", "", false); !pv.ReplacesData {
		t.Fatal("an unrecorded dataset was adopted without a warning")
	}
	e.zfs.Destroy("zroot/data/addon/demo")
	pv, _ := h.InstallReplacing(p, "", "", false)
	if pv.ReplacesData {
		t.Fatal("no dataset, yet a warning")
	}
	h.InstallReplacing(p, pv.Hash, "", false)
	if err := h.Uninstall("demo", true, false); err != nil {
		t.Fatal(err)
	}
	if pv, _ := h.InstallReplacing(e.pkgBy("1.0.0", `{}`, nil, ""), "", "", false); pv.ReplacesData {
		t.Fatal("a warning after a purge")
	}
}

// An unsigned package's warning says its publisher name is not verified; a signed package's
// preview has no warning, which is the control.
func TestUnsignedWarningSaysThePublisherIsNotVerified(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	pv, err := h.Install(e.pkgBy("1.0.0", `{}`, nil, ""), "", "")
	if err != nil || len(pv.Warnings) == 0 || !strings.Contains(strings.Join(pv.Warnings, " "), "publisher name") || !strings.Contains(strings.Join(pv.Warnings, " "), "not verified") {
		t.Errorf("unsigned: %v %v", err, pv.Warnings)
	}
	pv, err = h.Install(e.pkgBy("1.0.0", `{}`, &e.key, ""), "", "")
	if err != nil || len(pv.Warnings) != 0 {
		t.Errorf("signed: %v %v", err, pv.Warnings)
	}
}

// ADDON-REPLACE-1 (A-1330): the same publisher reinstalling under a different trusted key is a key
// rotation. It must not destroy the data nor ask for replace-data; it tells the operator both key
// fingerprints, and an approved install without accept-key-change fails closed naming both.
func TestReinstallWithRotatedKeyKeepsDataAfterAck(t *testing.T) {
	e := newEnv(t)
	k2, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	e.trust.Keys = append(e.trust.Keys, pkg.TrustedKey{Key: k2.Public(), Project: true})
	data := "zroot/data/addon/demo"
	secret := func() error {
		_, err := os.ReadFile(filepath.Join(e.zfs.Mountpoint(data), "secret"))
		return err
	}
	h := e.open()
	p1 := e.pkgBy("1.0.0", `{}`, &e.key, "")
	pv, _ := h.Install(p1, "", "")
	if _, err := h.Install(p1, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.zfs.Mountpoint(data), "secret"), []byte("token"), 0o600)
	h.Uninstall("demo", false, false)
	h = e.open() // the record survives a restart

	// Control: same publisher, same key. No warning, no flag, data kept.
	pv, err = h.InstallWith(p1, "", "", InstallOpts{})
	if err != nil || pv.ReplacesData || pv.KeyChange != nil || len(pv.Warnings) != 0 {
		t.Fatalf("same key: %v %+v", err, pv)
	}

	// Rotated key: warning naming both, replace-data not needed.
	p2 := e.pkgBy("1.0.0", `{}`, &k2, "")
	pv, err = h.InstallWith(p2, "", "", InstallOpts{})
	if err != nil || pv.ReplacesData || pv.KeyChange == nil {
		t.Fatalf("rotated preview: %v %+v", err, pv)
	}
	old, now := p1.Signer.KeyID, p2.Signer.KeyID
	if old == now || pv.KeyChange.Old != old || pv.KeyChange.New != now {
		t.Fatalf("fingerprints: %+v, want %s then %s", pv.KeyChange, old, now)
	}
	if w := strings.Join(pv.Warnings, " "); !strings.Contains(w, old) || !strings.Contains(w, now) {
		t.Fatalf("warning doesn't name both keys: %q", w)
	}
	// Approved, replace-data given, but the key change not acknowledged: refused, both named.
	_, err = h.InstallWith(p2, pv.Hash, "", InstallOpts{ReplaceData: true})
	if !errors.Is(err, ErrKeyChanged) || !strings.Contains(err.Error(), old) || !strings.Contains(err.Error(), now) {
		t.Fatalf("unacknowledged: %v", err)
	}
	if len(h.Installed()) != 0 || secret() != nil {
		t.Fatal("a refused install changed something")
	}
	if _, err := h.InstallWith(p2, pv.Hash, "", InstallOpts{AcceptKeyChange: true}); err != nil {
		t.Fatalf("acknowledged: %v", err)
	}
	if secret() != nil {
		t.Fatal("the data was destroyed by a key rotation")
	}
	// Now the new key's own: uninstall and reinstall with it, nothing to ask.
	h.Uninstall("demo", false, false)
	if pv, err := h.InstallWith(p2, "", "", InstallOpts{}); err != nil || pv.KeyChange != nil || pv.ReplacesData {
		t.Fatalf("after the rotation: %v %+v", err, pv)
	}
}

// A different publisher, even with a trusted key, still replaces the data (replace-data).
func TestReinstallByDifferentPublisherStillReplaces(t *testing.T) {
	e := newEnv(t)
	k2, _ := sign.Generate()
	e.trust.Keys = append(e.trust.Keys, pkg.TrustedKey{Key: k2.Public(), Publishers: []string{"acme"}})
	data := "zroot/data/addon/demo"
	h := e.open()
	p1 := e.pkgBy("1.0.0", `{}`, &e.key, "")
	pv, _ := h.Install(p1, "", "")
	h.Install(p1, pv.Hash, "")
	os.WriteFile(filepath.Join(e.zfs.Mountpoint(data), "secret"), []byte("token"), 0o600)
	h.Uninstall("demo", false, false)
	p2 := e.pkgFrom("acme", "1.0.0", `{}`, &k2, "")
	pv, err := h.InstallWith(p2, "", "", InstallOpts{})
	if err != nil || !pv.ReplacesData || pv.KeyChange != nil {
		t.Fatalf("preview: %v %+v", err, pv)
	}
	if _, err := h.InstallWith(p2, pv.Hash, "", InstallOpts{AcceptKeyChange: true}); !errors.Is(err, ErrReplaceData) {
		t.Fatalf("accept-key-change must not stand in for replace-data: %v", err)
	}
	if _, err := h.InstallWith(p2, pv.Hash, "", InstallOpts{ReplaceData: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(e.zfs.Mountpoint(data), "secret")); err == nil {
		t.Fatal("the other publisher's data was handed over")
	}
}
