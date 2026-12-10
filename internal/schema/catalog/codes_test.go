package catalog

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The catalogue's rule lists were checked against the code for the firewall only. A code the
// catalogue lists must be one the code can give, or its line must say it is not built (or retired), so
// that the catalogue says nothing as behaviour that the box does not do. The control: a code that is
// there is found, and a made-up one is not.
// exempt are codes whose catalogue lines are on the generated site, where a note would read oddly; each says
// where the behaviour is.
var exempt = map[string]string{
	"E-FW-34":  "buckets is range-checked by its type, so the operator sees E-TYPE",
	"W-FW-17":  "the allocator refuses, as an error, when no mark value is left; there is no warning before it",
	"W-QOS-11": "a leaf CAKE has no bandwidth setting (A-831), so the case it names cannot be written",
}

var codeRe = regexp.MustCompile(`\b[EW]-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+\b`)

// sourceText is every non-test Go, Rust and shell file of the tree (the code that can give a code).
func sourceText(t *testing.T) string {
	t.Helper()
	root := "../../.."
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "vendor", "third_party", "node_modules", "target", "docs", "site", "codes":
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(name)
		if ext != ".go" && ext != ".rs" && ext != ".sh" && ext != ".js" {
			return nil
		}
		if strings.HasSuffix(name, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		b.Write(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestEveryCatalogueCodeIsBuiltOrSaysItIsNot(t *testing.T) {
	inCode := map[string]bool{}
	for _, c := range codeRe.FindAllString(sourceText(t), -1) {
		inCode[c] = true
	}
	files, err := filepath.Glob(filepath.Join(specDir, "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no settings files: %v", err)
	}
	has := map[string]bool{}   // a line that says it is built or gives a reason
	lines := map[string]bool{} // listed at all
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(raw), "\n") {
			low := strings.ToLower(l)
			for _, c := range codeRe.FindAllString(l, -1) {
				lines[c] = true
				if strings.Contains(low, "not built") || strings.Contains(low, "retired") || strings.Contains(low, "not shown") {
					has[c] = true
				}
			}
		}
	}
	if len(lines) < 500 {
		t.Fatalf("only %d codes read from the catalogue: the check is looking in the wrong place", len(lines))
	}
	var bad []string
	for c := range lines {
		if !has[c] && !inCode[c] && exempt[c] == "" {
			bad = append(bad, c)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("in the catalogue, in no code, and with no line saying \"not built\", \"not shown\" or \"retired\": %v", bad)
	}
	// controls
	if !inCode["E-FW-01"] {
		t.Error("control: a code the firewall gives was not found in the source")
	}
	if inCode["E-NOPE-99999"] || inCode["E-FW-0"] {
		t.Error("control: a made-up code was found in the source")
	}
}
