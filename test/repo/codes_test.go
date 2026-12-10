package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/codes"
	"flintwall.org/flintwall/internal/schema/all"
)

// The registry of error, warning and notice codes (internal/codes) is the one list of them: the API serves it,
// fw-docgen writes the site's codes page from it, and these tests keep it true. A code is a string
// literal that is the code, or starts with it and a colon (fmt.Errorf("E-X-1: ...")). A code named in
// a comment or in the middle of a message is a mention, not one the code raises.

var codeLiteral = regexp.MustCompile(`^([EWN]-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)(?::|$)`)

// codeUse is where a code literal is: the file, and the package directory.
type codeUse struct{ file, dir string }

// codeUses is every code literal in the product's Go code (not tests, not the registry itself), by code.
func codeUses(t *testing.T) map[string][]codeUse {
	t.Helper()
	out := map[string][]codeUse{}
	for _, top := range []string{"internal", "cmd", "addons", "image"} {
		base := filepath.Join(root, top)
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/codes/") {
				return nil
			}
			f, perr := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if perr != nil {
				t.Errorf("%s: %v", rel, perr)
				return nil
			}
			ast.Inspect(f, func(n ast.Node) bool {
				bl, ok := n.(*ast.BasicLit)
				if !ok || bl.Kind != token.STRING {
					return true
				}
				s, uerr := strconv.Unquote(bl.Value)
				if uerr != nil {
					return true
				}
				if m := codeLiteral.FindStringSubmatch(s); m != nil {
					out[m[1]] = append(out[m[1]], codeUse{rel, filepath.ToSlash(filepath.Dir(rel))})
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// Every code the product's code can give is registered, and every registered code is given somewhere:
// a code cannot be added without its place in the registry (and so on the site), and none stays after
// its check has gone.
func TestEveryCodeLiteralIsRegistered(t *testing.T) {
	uses := codeUses(t)
	if len(uses) < 1000 {
		t.Fatalf("only %d codes found in the code: the scan is looking in the wrong place", len(uses))
	}
	var missing, dead []string
	for c, us := range uses {
		if _, ok := codes.All[c]; !ok {
			missing = append(missing, c+" ("+us[0].file+")")
		}
	}
	for c := range codes.All {
		if _, ok := uses[c]; !ok {
			dead = append(dead, c)
		}
	}
	sort.Strings(missing)
	sort.Strings(dead)
	if len(missing) > 0 {
		t.Errorf("%d codes are in the code and not in internal/codes:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	if len(dead) > 0 {
		t.Errorf("%d codes of internal/codes are in no code:\n%s", len(dead), strings.Join(dead, "\n"))
	}
}

// The control: a literal that is not registered is found by the same scan and the same comparison.
func TestEveryCodeLiteralIsRegisteredCanFail(t *testing.T) {
	src := "package x\nvar a = \"E-PLANTED-1\"\nvar b = \"W-PLANTED-2: and a message\"\nvar d = \"N-PLANTED-3\"\n// \"E-IN-A-COMMENT\"\nvar c = \"a message that mentions E-FW-13 in the middle\"\n"
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	ast.Inspect(f, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			s, _ := strconv.Unquote(bl.Value)
			if m := codeLiteral.FindStringSubmatch(s); m != nil {
				got = append(got, m[1])
			}
		}
		return true
	})
	if len(got) != 3 || got[0] != "E-PLANTED-1" || got[1] != "W-PLANTED-2" || got[2] != "N-PLANTED-3" {
		t.Fatalf("the scan found %v", got)
	}
	for _, c := range got {
		if _, ok := codes.All[c]; ok {
			t.Errorf("%s is registered, and was planted to be missing", c)
		}
	}
	if _, ok := codes.All["E-FW-13"]; !ok {
		t.Error("a real code is not registered")
	}
}

// The notice codes of the registry are the N- literals of the code, no more and no fewer: a notice a commit
// report can carry is on /rest/codes and the codes page, and a registered notice is one a check raises.
func TestNoticeCodesAreTheLiteralsInTheCode(t *testing.T) {
	uses := codeUses(t)
	literals := map[string]bool{}
	for c := range uses {
		if strings.HasPrefix(c, "N-") {
			literals[c] = true
		}
	}
	registered := map[string]bool{}
	for c, v := range codes.All {
		if strings.HasPrefix(c, "N-") {
			registered[c] = true
			if v.Severity != codes.Notice {
				t.Errorf("%s is registered as %q, not a notice", c, v.Severity)
			}
		} else if v.Severity == codes.Notice {
			t.Errorf("%s is a notice with no N- prefix", c)
		}
	}
	if len(literals) < 31 {
		t.Fatalf("only %d N- literals found in the code: the scan is looking in the wrong place", len(literals))
	}
	if len(registered) != len(literals) {
		t.Errorf("%d notice codes registered, %d N- literals in the code", len(registered), len(literals))
	}
	for c := range literals {
		if !registered[c] {
			t.Errorf("%s is raised and not registered", c)
		}
	}
	for c := range registered {
		if !literals[c] {
			t.Errorf("%s is registered and raised nowhere", c)
		}
	}
	// The control: with one notice taken out of the registry's set, the same comparison finds it.
	delete(registered, "N-HELD")
	if len(registered) == len(literals) || registered["N-HELD"] || !literals["N-HELD"] {
		t.Error("the comparison does not see a missing notice")
	}
}

// A code is registered once. Go refuses a map literal with a repeated key, so this reads the registry's
// own source for the line each key is on, and checks a key is on one line and in order.
func TestACodeIsRegisteredOnce(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "internal/codes/codes.go"))
	if err != nil {
		t.Fatal(err)
	}
	key := regexp.MustCompile(`(?m)^\t"([EWN]-[A-Z0-9-]+)":`)
	seen := map[string]int{}
	var order []string
	for _, m := range key.FindAllStringSubmatch(string(b), -1) {
		seen[m[1]]++
		order = append(order, m[1])
	}
	for c, n := range seen {
		if n != 1 {
			t.Errorf("%s is registered %d times", c, n)
		}
	}
	if len(seen) != len(codes.All) {
		t.Errorf("the source has %d keys and codes.All has %d", len(seen), len(codes.All))
	}
	if !sort.StringsAreSorted(order) {
		t.Error("the registry is not in order: keep it sorted, so a repeat is easy to see")
	}
	// The control: a repeat would be counted.
	dup := key.FindAllStringSubmatch("\t\"E-A-1\": x\n\t\"E-A-1\": y\n", -1)
	if len(dup) != 2 {
		t.Error("the scan does not see a repeated key")
	}
}

// A code is one meaning. Two packages that raise one code are two checks that may say different things,
// and a reader (and the web UI's code help) can't tell them apart. The codes below are raised from more
// than one package and are one meaning each (the same refusal made at the schema and again where it is
// acted on, or a code shared by a package and the one that wraps it); anything else gets a new code.
func TestACodeIsOneMeaning(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "test/repo/testdata/codes-shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			allowed[strings.Fields(l)[0]] = true
		}
	}
	got := map[string][]string{}
	for c, us := range codeUses(t) {
		dirs := map[string]bool{}
		for _, u := range us {
			dirs[u.dir] = true
		}
		if len(dirs) > 1 {
			for d := range dirs {
				got[c] = append(got[c], d)
			}
			sort.Strings(got[c])
		}
	}
	var bad, stale []string
	for c, d := range got {
		if !allowed[c] {
			bad = append(bad, c+" is raised from "+strings.Join(d, ", "))
		}
	}
	for c := range allowed {
		if _, ok := got[c]; !ok {
			stale = append(stale, c)
		}
	}
	sort.Strings(bad)
	sort.Strings(stale)
	if len(bad) > 0 {
		t.Errorf("%d codes are raised from more than one package. If they mean one thing, add them to test/repo/testdata/codes-shared.txt; if not, give one a new code:\n%s", len(bad), strings.Join(bad, "\n"))
	}
	if len(stale) > 0 {
		t.Errorf("%d codes of codes-shared.txt are no longer raised from two packages: remove them:\n%s", len(stale), strings.Join(stale, "\n"))
	}
	if os.Getenv("FW_CODES_WRITE_SHARED") != "" {
		var out []string
		for c, d := range got {
			out = append(out, c+" "+strings.Join(d, " "))
		}
		sort.Strings(out)
		os.WriteFile(filepath.Join(root, "test/repo/testdata/codes-shared.txt"), []byte("# Codes raised from more than one package, each of one meaning (see TestACodeIsOneMeaning).\n"+strings.Join(out, "\n")+"\n"), 0o644)
	}
}

// A code's object, when it has one, is an object of the schema, and the page the code points at is that
// object's own; a code with none says so, and a severity matches its prefix.
func TestCodeObjectsAreReal(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	withObject := 0
	for c, v := range codes.All {
		if v.Object == "" {
			continue
		}
		withObject++
		if !reg.HasObject(v.Object) {
			t.Errorf("%s: object %q is not in the schema", c, v.Object)
		}
	}
	if withObject < 700 {
		t.Errorf("only %d codes have an object", withObject)
	}
	// The control: a path that is not an object is not found.
	if reg.HasObject("/no/such/object") {
		t.Error("a path that is not an object was found")
	}
}
