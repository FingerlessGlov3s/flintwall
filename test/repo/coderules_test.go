package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// codeRules is the rule word each code is raised with, by code and package directory, where the call names
// one: a row check's c.Error or c.Warn (code, field, rule, message), and a problem written out with Code and
// Rule.
func codeRules(t *testing.T) map[string]map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]map[string]bool{}
	note := func(code, dir, rule string) {
		if out[code] == nil {
			out[code] = map[string]map[string]bool{}
		}
		if out[code][dir] == nil {
			out[code][dir] = map[string]bool{}
		}
		out[code][dir][rule] = true
	}
	lit := func(e ast.Expr) (string, bool) {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(bl.Value)
		return s, err == nil
	}
	for _, top := range []string{"internal", "cmd", "addons", "image"} {
		filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			dir := filepath.ToSlash(filepath.Dir(rel))
			f, perr := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if perr != nil {
				return nil
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok || (sel.Sel.Name != "Warn" && sel.Sel.Name != "Error") || len(x.Args) < 4 {
						return true
					}
					code, ok1 := lit(x.Args[0])
					rule, ok2 := lit(x.Args[2])
					if ok1 && ok2 && codeLiteral.MatchString(code) {
						note(code, dir, rule)
					}
				case *ast.CompositeLit:
					var code, rule string
					for _, el := range x.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						k, _ := kv.Key.(*ast.Ident)
						if k == nil {
							continue
						}
						if v, ok := lit(kv.Value); ok {
							switch k.Name {
							case "Code":
								code = v
							case "Rule":
								rule = v
							}
						}
					}
					if code != "" && rule != "" && codeLiteral.MatchString(code) {
						note(code, dir, rule)
					}
				}
				return true
			})
			return nil
		})
	}
	return out
}

// severalRules are the shared codes whose one meaning is raised under several rule words, each with why.
var severalRules = map[string]string{
	"E-BODY":      "the request's body can't be read: its JSON, its fields or the body itself",
	"E-CANDIDATE": "the candidate named can't be used: none given, or it is being committed",
	"E-CT-13":     "a container's user or group would be root or a reserved id",
	"E-CT-30":     "an image's source is not one the box may pull from: no registry, or outside its prefix",
	"E-PERM":      "the general refusal for a permission; the rule word says which",
	"E-SESSION":   "the session can't do this: it is gone, or held from committing",
	"E-TYPE":      "the general refusal of a value: its type, an id given twice or an immutable field",
	"E-UNKNOWN":   "the general refusal of a name the schema does not have: a field or an object",
	"E-WHEN":      "a field set where its condition says it does not apply",
}

// A code shared by two packages (codes-shared.txt) is one meaning there: the two raise it with one rule word.
// W-USER-2 was raised by a rollback ("credentials") and by the user settings ("off": no lockout), so the
// acknowledgement of one was the acknowledgement of the other in the same commit; the second now
// has its own code. A code whose shared uses name more than one rule is listed here only with the reason.
func TestASharedCodeIsRaisedWithOneRule(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "test/repo/testdata/codes-shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rules := codeRules(t)
	if len(rules) < 300 {
		t.Fatalf("only %d codes found with a rule word: the scan is looking in the wrong place", len(rules))
	}
	var bad []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		code := strings.Fields(l)[0]
		words := map[string]bool{}
		for _, rs := range rules[code] {
			for r := range rs {
				words[r] = true
			}
		}
		if len(words) > 1 && severalRules[code] == "" {
			var ws []string
			for w := range words {
				ws = append(ws, w)
			}
			sort.Strings(ws)
			bad = append(bad, code+": "+strings.Join(ws, ", "))
		}
	}
	sort.Strings(bad)
	for _, x := range bad {
		t.Error("a shared code raised with more than one rule: " + x)
	}
}
