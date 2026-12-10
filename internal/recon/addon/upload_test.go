package addon_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/sign"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// T-ADDON-UPLOAD-1 (A-1881): a package is uploaded through the API in chunks by a user with the
// addon permission, and installed from there. Each refusal has its positive control: the same upload
// done right goes through.
func TestUploadThenInstall(t *testing.T) {
	e := setup(t)
	good, err := os.ReadFile(filepath.Join(e.uploadDir, "demo.fwa"))
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(e.uploadDir, "demo.fwa"))
	sum := sha256.Sum256(good)
	hexSum := hex.EncodeToString(sum[:])
	half := len(good) / 2

	// A wrong offset is refused, naming where the file ends.
	if _, err := e.action(t, "", "upload", F{"file": "up.fwa", "data": b64(good[:half])}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.action(t, "", "upload", F{"file": "up.fwa", "offset": int64(half + 1), "data": b64(good[half:])}); err == nil || !strings.Contains(err.Error(), "send from offset") {
		t.Fatalf("a wrong offset: %v", err)
	}
	// Not installable while partial: its name is not the package's.
	if _, err := e.action(t, "", "install", F{"file": "up.fwa"}); err == nil {
		t.Fatal("a partial upload installs")
	}
	// A hash that doesn't match deletes the file.
	_, err = e.action(t, "", "upload", F{"file": "up.fwa", "offset": int64(half), "data": b64(good[half:]), "done": true, "sha256": strings.Repeat("0", 64)})
	if err == nil || !hasArgCode(err, "E-ADDON-3") || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a hash mismatch: %v", err)
	}
	if ents, _ := os.ReadDir(e.uploadDir); len(ents) != 0 {
		t.Fatalf("a refused upload left %v", ents)
	}
	// The control: the same file, in two chunks, with its hash.
	if _, err := e.action(t, "", "upload", F{"file": "up.fwa", "data": b64(good[:half])}); err != nil {
		t.Fatal(err)
	}
	out, err := e.action(t, "", "upload", F{"file": "up.fwa", "offset": int64(half), "data": b64(good[half:]), "done": true, "sha256": hexSum})
	if err != nil || out["sha256"] != hexSum || out["uploaded"] != true {
		t.Fatalf("upload: %v %v", out, err)
	}
	if fi, err := os.Stat(filepath.Join(e.uploadDir, "up.fwa")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the uploaded file: %v %v", fi, err)
	}
	st, _ := e.b.Engine.RowStatus(bg, e.a, system.AddonSettingsPath, "singleton")
	if !strings.Contains(strings.Join(anyStrings(st), "\n"), "up.fwa: ") {
		t.Fatalf("the settings status doesn't list the upload: %v", st)
	}
	out, err = e.action(t, "", "install", F{"file": "up.fwa"})
	if err != nil || out["name"] != "demo" {
		t.Fatalf("install of the upload: %v %v", out, err)
	}
	if _, err := e.action(t, "", "install", F{"file": "up.fwa", "approve": out["approval-hash"]}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.action(t, "", "remove-upload", F{"file": "up.fwa"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.action(t, "", "remove-upload", F{"file": "up.fwa"}); err == nil {
		t.Fatal("a second remove of the same file succeeds")
	}

	// Not a package: refused on its first chunk, and nothing is left.
	junk := []byte(strings.Repeat("not a package ", 100))
	if _, err := e.action(t, "", "upload", F{"file": "junk.fwa", "data": b64(junk)}); err == nil || !strings.Contains(err.Error(), "not an addon package") {
		t.Fatalf("junk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.uploadDir, ".upload-junk.fwa.part")); err == nil {
		t.Fatal("a refused first chunk was kept")
	}
	// Signed by a key the box doesn't trust: refused once the signature is in, with allow-unsigned off.
	other, _ := sign.Generate()
	m, _ := manifest.Parse([]byte(demo))
	byOther, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(demo), Mode: 0o644}, "bin/x86_64/demo": {Data: elf(), Mode: 0o755}}, &other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.action(t, "", "upload", F{"file": "other.fwa", "data": b64(byOther), "done": true}); err == nil || !strings.Contains(err.Error(), "doesn't trust") {
		t.Fatalf("an untrusted signer: %v", err)
	}

	// A user without the addon permission is refused, as for install; with it (the control above) not.
	perms := commit.AllPerms()
	delete(perms, commit.PermAddon)
	carol := commit.Actor{User: "carol", Via: "api", Perms: perms}
	s, err := e.b.Engine.NewSession(carol)
	if err != nil {
		t.Fatal(err)
	}
	carol.Session = s.ID
	if _, err := e.b.Engine.RunAction(bg, carol, system.AddonPath, "", "upload", F{"file": "up.fwa", "data": b64(good), "done": true}); err == nil || !strings.Contains(err.Error(), "addon") {
		t.Fatalf("an upload without the addon permission: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.uploadDir, "up.fwa")); err == nil {
		t.Fatal("the refused user's upload is on the box")
	}
}

func anyStrings(m map[string]any) []string {
	var out []string
	for _, v := range m {
		switch x := v.(type) {
		case []string:
			out = append(out, x...)
		case []any:
			for _, i := range x {
				if s, ok := i.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// hasArgCode says the refusal is of the caller's argument and carries a code.
func hasArgCode(err error, code string) bool {
	var ce *commit.Error
	return errors.As(err, &ce) && ce.Kind == commit.ErrInvalid && ce.Problems[0].Code == code && ce.Problems[0].Field != ""
}
