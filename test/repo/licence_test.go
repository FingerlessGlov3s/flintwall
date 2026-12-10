// Package repotest holds checks on the repository itself, rather than on the product.
package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../.."

// The project is AGPL-3.0 (D-01), so a manifest must not tell a downstream user anything else.
var agpl = map[string]bool{"AGPL-3.0-only": true, "AGPL-3.0-or-later": true}

var (
	licenceLine = regexp.MustCompile(`(?m)^license\s*=\s*"([^"]*)"`)
	inherits    = regexp.MustCompile(`(?m)^license\.workspace\s*=\s*true`)
)

// manifestProblem says what is wrong with one Cargo manifest's licence, given the workspace manifest it
// may inherit from ("" if it has none).
func manifestProblem(manifest, workspace string) string {
	if inherits.MatchString(manifest) {
		if workspace == "" {
			return "inherits a licence from a workspace that isn't there"
		}
		manifest = workspace
	}
	m := licenceLine.FindStringSubmatch(manifest)
	if m == nil {
		return "declares no licence"
	}
	if !agpl[m[1]] {
		return "declares " + m[1] + ", and the project is AGPL-3.0"
	}
	return ""
}

func TestManifestLicenceCheckCanFail(t *testing.T) {
	good := "[package]\nlicense = \"AGPL-3.0-only\"\n"
	for name, c := range map[string]struct{ manifest, ws, want string }{
		"positive control": {good, "", ""},
		"inherited, good":  {"license.workspace = true\n", good, ""},
		"MIT":              {"license = \"MIT\"\n", "", "MIT"},
		"inherited MIT":    {"license.workspace = true\n", "license = \"MIT\"\n", "MIT"},
		"none":             {"[package]\nname = \"x\"\n", "", "no licence"},
		"inherits nothing": {"license.workspace = true\n", "", "isn't there"},
		"a different AGPL": {"license = \"AGPL-1.0\"\n", "", "AGPL-1.0"},
	} {
		got := manifestProblem(c.manifest, c.ws)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestTopLevelLicenceIsAGPL(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b[:200]), "GNU AFFERO GENERAL PUBLIC LICENSE") {
		t.Fatal("LICENSE isn't the AGPL, so the manifests below are checked against the wrong thing")
	}
}

// Every first-party Cargo manifest says AGPL-3.0, and the check found some.
func TestCargoManifestsAreAGPL(t *testing.T) {
	seen := 0
	err := filepath.WalkDir(filepath.Join(root, "rust"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "target" || d.Name() == "vendor") {
			return fs.SkipDir
		}
		if d.IsDir() || d.Name() != "Cargo.toml" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		ws, _ := os.ReadFile(filepath.Join(root, "rust", "Cargo.toml"))
		if strings.Contains(string(b), "[workspace]") {
			ws = nil
			b = []byte(strings.ReplaceAll(string(b), "[workspace.package]", "[package]"))
		}
		seen++
		if msg := manifestProblem(string(b), string(ws)); msg != "" {
			t.Errorf("%s %s", p, msg)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 3 {
		t.Errorf("found %d manifests under rust/, and there are three", seen)
	}
}

// A mixed-licence repository says so at its root. The three community files exist, the
// security contact is a placeholder that says it must be replaced, and the notice names every
// bundled third-party licence.
func TestCommunityFilesExist(t *testing.T) {
	for _, f := range []string{"SECURITY.md", "CONTRIBUTING.md", "NOTICE", "sdk/LICENSE"} {
		if b, err := os.ReadFile(filepath.Join(root, f)); err != nil || len(strings.TrimSpace(string(b))) < 100 {
			t.Errorf("%s is missing or empty", f)
		}
	}
	sec, _ := os.ReadFile(filepath.Join(root, "SECURITY.md"))
	if strings.Contains(string(sec), "example.org") && !strings.Contains(string(sec), "to be replaced") {
		t.Error("SECURITY.md has a placeholder contact that doesn't say it is to be replaced before publication")
	}
}

func TestNoticeNamesEveryThirdPartyLicence(t *testing.T) {
	notice, err := os.ReadFile(filepath.Join(root, "NOTICE"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "third_party"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range entries {
		if _, err := os.Stat(filepath.Join(root, "third_party", e.Name(), "LICENSE")); err != nil {
			continue
		}
		found++
		if !strings.Contains(string(notice), "third_party/"+e.Name()) {
			t.Errorf("NOTICE doesn't name third_party/%s, which carries a LICENSE", e.Name())
		}
	}
	if found == 0 {
		t.Error("found no third_party licence: the check is looking at the wrong thing")
	}
}
