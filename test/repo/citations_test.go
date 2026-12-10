package repotest

import (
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
)

// The coverage maps in test/net give reasons that name tests ("read back in TestXxx"). A name
// that no test defines any more is a stale reason. test/net's binary runs on a lab VM with no source
// tree, so the source scan lives here, where the source is. It reads every string literal in
// test/net's Go files, which holds each reason however its map is built.

var (
	testDef  = regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]*)\(`)
	testCite = regexp.MustCompile(`\bTest[A-Z][A-Za-z0-9_]*`)
	// A string that merely shapes a test run, such as "-test.run=^TestHelperAsk$", is not a citation.
	runShape = regexp.MustCompile(`test\.run|\^Test|Test[A-Za-z0-9_]*\$`)
)

func definedTests(t testing.TB) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, dir := range []string{"test", "internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && localBuildTree(p) {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, "_test.go") {
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				for _, m := range testDef.FindAllSubmatch(b, -1) {
					out[string(m[1])] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(out) < 100 {
		t.Fatalf("found %d tests, so the scan is looking in the wrong place", len(out))
	}
	return out
}

// staleCitations lists the test names cited in the string literals of Go source that no test defines.
func staleCitations(file, src string, defined map[string]bool) []string {
	f, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
	if err != nil {
		return []string{file + ": " + err.Error()}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil || runShape.MatchString(s) {
			return true
		}
		for _, name := range testCite.FindAllString(s, -1) {
			if !defined[name] {
				out = append(out, file+": cites "+name+", which no test file defines")
			}
		}
		return true
	})
	return out
}

func TestCitationCheckCanFail(t *testing.T) {
	defined := map[string]bool{"TestReal": true}
	good := `package x
var m = map[string]string{"a b": "read back in TestReal from the daemon"}`
	bad := `package x
var m = map[string]string{"a b": "read back in TestRenamedAway from the daemon"}`
	if got := staleCitations("x.go", good, defined); len(got) != 0 {
		t.Errorf("a good citation failed: %v", got)
	}
	if got := staleCitations("x.go", bad, defined); len(got) != 1 || !strings.Contains(got[0], "TestRenamedAway") {
		t.Errorf("a stale citation passed: %v", got)
	}
}

func TestCitedTestsExist(t *testing.T) {
	defined := definedTests(t)
	files, err := filepath.Glob(filepath.Join(root, "test", "net", "*_test.go"))
	if err != nil || len(files) < 50 {
		t.Fatalf("found %d files in test/net: %v", len(files), err)
	}
	for _, f := range files {
		// The checker's own fixtures cite made-up names on purpose.
		if filepath.Base(f) == "reasons_test.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range staleCitations(filepath.Base(f), string(b), defined) {
			t.Error(p)
		}
	}
}
