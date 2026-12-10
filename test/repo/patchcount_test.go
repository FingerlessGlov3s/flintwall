package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// D-80 says how many of BIRD's bugs the image patches, and image/patches/README.md lists them. The
// number D-80 gives has to be the number of patch files, so a fourth patch added to the directory
// without the decision (or one dropped without it) fails here.
func TestBirdPatchCountMatchesDecision(t *testing.T) {
	root := repoRoot(t)
	files, _ := filepath.Glob(filepath.Join(root, "image", "patches", "bird", "*.patch"))
	words := map[string]int{"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
	dec, err := os.ReadFile(filepath.Join(root, "docs", "spec", "14-decisions.md"))
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for _, l := range strings.Split(string(dec), "\n") {
		if strings.HasPrefix(l, "| D-80 ") {
			row = l
		}
	}
	m := regexp.MustCompile(`BIRD's (\w+) bugs`).FindStringSubmatch(row)
	if m == nil {
		t.Fatal(`D-80 does not say "BIRD's <number> bugs"`)
	}
	if n := words[m[1]]; n != len(files) {
		t.Errorf("D-80 says %s of BIRD's bugs are patched, and image/patches/bird has %d patches: %v", m[1], len(files), files)
	}
	readme, err := os.ReadFile(filepath.Join(root, "image", "patches", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.Contains(string(readme), filepath.Base(f)) {
			t.Errorf("image/patches/README.md does not list %s", filepath.Base(f))
		}
	}
}
