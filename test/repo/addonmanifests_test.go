package repotest

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What an addon's manifest asks for is shown at install as something it needs, and is reach an
// exploited addon has for nothing. For each addon in the tree, every event it subscribes to is named in
// its code, and every path it may read is a path its code reads. The control is the same check passing
// for what the code does use, which is most of them.
func TestAddonManifestsAskOnlyForWhatTheCodeUses(t *testing.T) {
	manifests, err := filepath.Glob(filepath.Join(root, "addons", "*", "manifest.json"))
	if err != nil || len(manifests) == 0 {
		t.Fatalf("no addon manifests: %v", err)
	}
	for _, mf := range manifests {
		dir := filepath.Dir(mf)
		b, err := os.ReadFile(mf)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Capabilities struct {
				Events []string `json:"events"`
				Read   []string `json:"read"`
			} `json:"capabilities"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", mf, err)
		}
		var src strings.Builder
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				b, _ := os.ReadFile(p)
				src.Write(b)
			}
			return nil
		})
		code := src.String()
		used := 0
		for _, ev := range m.Capabilities.Events {
			if !strings.Contains(code, `"`+ev+`"`) {
				t.Errorf("%s asks for the event %s, and its code never names it", filepath.Base(dir), ev)
			} else {
				used++
			}
		}
		for _, p := range m.Capabilities.Read {
			if !strings.Contains(code, `"`+p+`"`) {
				t.Errorf("%s may read %s, and its code never reads it", filepath.Base(dir), p)
			} else {
				used++
			}
		}
		if used == 0 && filepath.Base(dir) != "vpn-manager" {
			t.Errorf("%s: nothing in its manifest was found in its code: the check is not looking", filepath.Base(dir))
		}
	}
}
