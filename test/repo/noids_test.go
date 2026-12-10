package repotest

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// A-1440: no end user sees an internal id. Decision (A-nnn, D-nn), review (R01-13, N-4, S-6), test
// (T-HA-4) and open-question (REBIND-3) ids belong in comments, specs and commits. Error and warning
// codes (E-DHCP-12, W-FW-12) are part of the product and stay.

// internalID matches the id forms. The \b before keeps it off the tail of a longer word; the
// alternatives are: A-12, D-3, R04-4, N-4, S-6, T-HA-4, and an open-question id such as REBIND-3 or
// UPD-FLOW-1 (two or more capitals, optional more capitals groups, a number).
var internalID = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])((?:[ADNS]-[0-9]+|R[0-9]{2}-[0-9]+|T-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]+|[A-Z]{2,}(?:-[A-Z]+)*-[0-9]+))\b`)

// notIDs are standards and formats that look like an id.
var notIDs = map[string]bool{
	"SHA-1": true, "SHA-256": true, "SHA-384": true, "SHA-512": true, "SHA3-256": true, "UTF-8": true, "UTF-16": true,
	"AES-128": true, "AES-256": true, "ECDSA-256": true, "RSA-2048": true, "RSA-4096": true, "ISO-8601": true,
	"RFC-3339": true, "IPv-4": true, "IEEE-754": true, "ED-25519": true, "SHA-224": true, "AES-192": true, "AGPL-3": true, "ULA-5": true, "HMAC-256": true,
}

// idsIn returns the internal ids in s. E- and W- codes are not matched by the pattern.
func idsIn(s string) []string {
	var out []string
	for _, m := range internalID.FindAllStringSubmatch(s, -1) {
		id := m[1]
		if notIDs[id] || strings.HasPrefix(id, "CVE-") || strings.HasPrefix(id, "E-") || strings.HasPrefix(id, "W-") {
			continue
		}
		out = append(out, id)
	}
	return out
}

// pendingFiles are files on running branches that still hold ids in user-facing strings. They are
// skipped, and the coordinator clears them once the branch has merged.
//
// Cleared after the branch merges; each entry lists the ids still in it.
var pendingFiles = map[string]bool{}

// pendingObjects are schema paths defined in pendingFiles, skipped by the registry walk for the same
// reason.
var pendingObjects = []string{}

// exempt lists string literals that are allowed to look like an id, with the reason.
var exempt = map[string]string{}

type hit struct{ where, id, text string }

// scanGo returns the id hits in the string literals of the non-test .go files under dirs.
func scanGo(t testing.TB, root string, dirs []string, skip map[string]bool) []hit {
	var out []hit
	fset := token.NewFileSet()
	for _, d := range dirs {
		_ = filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if skip[rel] || strings.Contains(rel, "/testdata/") || strings.Contains(rel, "/vendor/") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, 0) // no comments: only literals
			if err != nil {
				t.Errorf("%s: %v", rel, err)
				return nil
			}
			ast.Inspect(f, func(n ast.Node) bool {
				// Import paths are literals too, and never shown.
				if _, ok := n.(*ast.ImportSpec); ok {
					return false
				}
				bl, ok := n.(*ast.BasicLit)
				if !ok || bl.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(bl.Value)
				if err != nil {
					return true
				}
				if _, ok := exempt[rel+": "+s]; ok {
					return true
				}
				for _, id := range idsIn(s) {
					out = append(out, hit{fset.Position(bl.Pos()).String(), id, s})
				}
				return true
			})
			return nil
		})
	}
	return out
}

func repoRoot(t testing.TB) string {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(filepath.Dir(wd))
}

func report(t *testing.T, hits []hit) {
	t.Helper()
	for _, h := range hits {
		txt := h.text
		if len(txt) > 110 {
			txt = txt[:110] + "..."
		}
		t.Errorf("%s: internal id %s in user-facing text: %q", filepath.ToSlash(h.where), h.id, txt)
	}
}

func TestNoInternalIDsInGoStrings(t *testing.T) {
	report(t, scanGo(t, repoRoot(t), []string{"internal", "cmd", "image"}, pendingFiles))
}

// scriptLiterals returns the quoted strings on the lines of a shell script that are not comments: the
// text an echo, logger or fwlog line shows a person.
func scriptLiterals(src string) []string {
	lit := regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'`)
	var out []string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		out = append(out, lit.FindAllString(line, -1)...)
	}
	return out
}

// TestNoInternalIDsInInitScripts holds the boot scripts' log lines to the same rule as the Go strings: a
// line on the console or in the boot log is read by the person who set the box up.
func TestNoInternalIDsInInitScripts(t *testing.T) {
	root := repoRoot(t)
	var hits []hit
	for _, dir := range [][]string{{"etc", "init.d"}, {"usr", "libexec", "flintwall"}} {
		_ = filepath.WalkDir(filepath.Join(append([]string{root, "image", "overlay"}, dir...)...), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			for _, l := range scriptLiterals(string(b)) {
				for _, id := range idsIn(l) {
					hits = append(hits, hit{filepath.ToSlash(rel), id, l})
				}
			}
			return nil
		})
	}
	report(t, hits)
}

// TestInitScriptCheckCanFail plants an id in a log line and in a comment: only the log line is found.
func TestInitScriptCheckCanFail(t *testing.T) {
	src := "# A-453 in a comment is fine\nfwlog \"had exec on (A-453)\"\nfwlog 'single quoted (D-77)'\nfwlog \"E-X-1 fine\"\n"
	var ids []string
	for _, l := range scriptLiterals(src) {
		ids = append(ids, idsIn(l)...)
	}
	if len(ids) != 2 || ids[0] != "A-453" || ids[1] != "D-77" {
		t.Errorf("found %v, want A-453 and D-77", ids)
	}
}

// TestNoInternalIDsInSchemaHelp walks every object, field, status field, action and action arg.
func TestNoInternalIDsInSchemaHelp(t *testing.T) {
	var hits []hit
	for _, o := range all.Objects() {
		if pendingObject(o.Path) {
			continue
		}
		hits = append(hits, helpIDs(o.Path, "object title", o.Title)...)
		hits = append(hits, helpIDs(o.Path, "object help", o.Help)...)
		for _, f := range o.Fields {
			hits = append(hits, helpIDs(o.Path, "field "+f.Name, f.Help)...)
		}
		for _, s := range o.Status {
			hits = append(hits, helpIDs(o.Path, "status "+s.Name, s.Help)...)
		}
		for _, a := range o.Actions {
			hits = append(hits, helpIDs(o.Path, "action "+a.Name, a.Help)...)
			for _, f := range a.Args {
				hits = append(hits, helpIDs(o.Path, "action "+a.Name+" arg "+f.Name, f.Help)...)
			}
		}
	}
	report(t, hits)
}

func pendingObject(path string) bool {
	for _, p := range pendingObjects {
		if path == p {
			return true
		}
	}
	return false
}

func helpIDs(path, what, s string) []hit {
	var out []hit
	for _, id := range idsIn(s) {
		out = append(out, hit{path + " " + what, id, s})
	}
	return out
}

// TestNoInternalIDsInRustStrings is a simple scan: any "..." literal on a line of a .rs file that is
// not a comment. Raw strings and multi-line strings are checked line by line.
func TestNoInternalIDsInRustStrings(t *testing.T) {
	root := repoRoot(t)
	lit := regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	var hits []hit
	_ = filepath.WalkDir(filepath.Join(root, "rust"), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() && (e.Name() == "target" || e.Name() == "vendor" || e.Name() == "tests") {
			return fs.SkipDir
		}
		if e.IsDir() || !strings.HasSuffix(p, ".rs") {
			return nil
		}
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		inTests := false
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "#[cfg(test)]") {
				inTests = true // tests sit at the end of a file
			}
			if inTests {
				break
			}
			code := line
			if strings.HasPrefix(strings.TrimSpace(code), "//") {
				continue
			}
			for _, l := range lit.FindAllString(code, -1) {
				for _, id := range idsIn(l) {
					hits = append(hits, hit{filepath.ToSlash(rel) + ":" + strconv.Itoa(i+1), id, l})
				}
			}
		}
		return nil
	})
	report(t, hits)
}

// TestNoIDsCheckCanFail shows the matcher flags each form and lets codes through.
func TestNoIDsCheckCanFail(t *testing.T) {
	for _, s := range []string{"the rule (A-534)", "see R04-4 here", "D-29 says", "per N-4", "S-6", "T-HA-4 covers it", "REBIND-3 open", "UPD-FLOW-1"} {
		if len(idsIn(s)) == 0 {
			t.Errorf("%q should be flagged", s)
		}
	}
	for _, s := range []string{"E-DHCP-12: no lease", "W-FW-12 shadowed", "SHA-256 digest", "UTF-8", "IPv6-only", "ED-25519"} {
		if got := idsIn(s); len(got) != 0 {
			t.Errorf("%q should pass, got %v", s, got)
		}
	}
	// A temp tree with an id in a string and one in a comment: only the string fails.
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "internal", "x"), 0o755)
	src := "package x\n\n// A-1 in a comment is fine.\nvar S = \"bad (A-1)\"\nvar Ok = \"E-X-1 fine\"\n"
	_ = os.WriteFile(filepath.Join(dir, "internal", "x", "x.go"), []byte(src), 0o644)
	h := scanGo(t, dir, []string{"internal"}, nil)
	if len(h) != 1 || h[0].id != "A-1" {
		t.Errorf("scanGo hits = %v, want exactly A-1", h)
	}
}

// manifestStrings is every string value in a JSON document.
func manifestStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			manifestStrings(e, out)
		}
	case map[string]any:
		for _, e := range x {
			manifestStrings(e, out)
		}
	}
}

// A shipped addon's manifest is shown to the user through /rest/schema and the CLI's help once the addon is
// installed, so its words follow the same rule as the core's (P8-18-9).
func TestNoInternalIDsInShippedAddonManifests(t *testing.T) {
	manifests, err := filepath.Glob(filepath.Join(repoRoot(t), "addons", "*", "manifest.json"))
	if err != nil || len(manifests) < 3 {
		t.Fatalf("addon manifests: %d, %v", len(manifests), err)
	}
	for _, mf := range manifests {
		b, err := os.ReadFile(mf)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", mf, err)
		}
		var ss []string
		manifestStrings(doc, &ss)
		for _, s := range ss {
			for _, id := range idsIn(s) {
				t.Errorf("%s: internal id %s in a manifest string: %q", filepath.Base(filepath.Dir(mf)), id, s)
			}
		}
	}
}

// The control: the same scan reports an id that is there.
func TestNoInternalIDsInShippedAddonManifestsCanFail(t *testing.T) {
	var ss []string
	var doc any
	if err := json.Unmarshal([]byte(`{"fields":[{"help":"UPnP (A-334): on or off"},{"help":"fine"}]}`), &doc); err != nil {
		t.Fatal(err)
	}
	manifestStrings(doc, &ss)
	var ids []string
	for _, s := range ss {
		ids = append(ids, idsIn(s)...)
	}
	if len(ids) != 1 || ids[0] != "A-334" {
		t.Errorf("found %v, want just A-334", ids)
	}
}
