package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// An action the schema declares is one some code does. A window built from the schema offers every
// action, and one that nothing runs answers E-ACTION-NOT-BUILT. The check is the weakest that still finds
// the case: the action's name is a string literal in the product's code outside the schema, the registry of
// codes and the docs generator, which only declare it. A name several objects share can hide one that is not
// built; the engine's own refusal (E-ACTION-NOT-BUILT) is what says so at run time.
//
// handledByPath lists the declared actions whose code answers by the object's path and never names the action,
// each with where; a test refuses an entry that is not declared. An action with no code at all is not listed
// here: it is built or taken out.
var handledByPath = map[string]string{
	"/firewall/simulate evaluate": "the object's only action: the firewall answers the path (internal/recon/fw/actions.go) whatever the name",
}

func actionLiterals(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	skip := []string{"internal/schema/", "internal/codes/", "internal/docgen/"}
	for _, top := range []string{"internal", "cmd", "addons"} {
		_ = filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for _, s := range skip {
				if strings.HasPrefix(rel, s) {
					return nil
				}
			}
			f, perr := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if perr != nil {
				t.Errorf("%s: %v", rel, perr)
				return nil
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if s, err := strconv.Unquote(bl.Value); err == nil {
						out[s] = true
						// Code keys an action as a path and a name ("/ip/dns flush-name", or a path with " flush-name" added): the name is the last word.
						if i := strings.LastIndexByte(s, ' '); i >= 0 && (strings.HasPrefix(s, "/") || i == 0) && !strings.Contains(s[i+1:], " ") {
							out[s[i+1:]] = true
						}
					}
				}
				return true
			})
			return nil
		})
	}
	return out
}

// unbuilt is the declared actions whose name is in no code.
func unbuilt(objs []*schema.Object, lits map[string]bool) []string {
	var out []string
	for _, o := range objs {
		for _, a := range o.Actions {
			if !lits[a.Name] {
				out = append(out, o.Path+" "+a.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestEveryDeclaredActionHasCode(t *testing.T) {
	lits := actionLiterals(t)
	if len(lits) < 5000 {
		t.Fatalf("only %d string literals read: the scan is looking in the wrong place", len(lits))
	}
	objs := all.Objects()
	declared := map[string]bool{}
	for _, o := range objs {
		for _, a := range o.Actions {
			declared[o.Path+" "+a.Name] = true
		}
	}
	for _, k := range unbuilt(objs, lits) {
		if _, ok := handledByPath[k]; !ok {
			t.Errorf("%s is declared and its name is in no code: build it, or take it out of the schema and the catalogue", k)
		}
	}
	for k, why := range handledByPath {
		if !declared[k] {
			t.Errorf("handledByPath lists %s, which is not declared (%s)", k, why)
		}
	}
}

// The control: an action no code names is found, and one that is named is not.
func TestEveryDeclaredActionHasCodeCanFail(t *testing.T) {
	objs := []*schema.Object{{Path: "/x", Actions: []schema.Action{{Name: "done"}, {Name: "never"}}}}
	got := unbuilt(objs, map[string]bool{"done": true})
	if len(got) != 1 || got[0] != "/x never" {
		t.Errorf("found %v, want just /x never", got)
	}
	if len(unbuilt(objs, map[string]bool{"done": true, "never": true})) != 0 {
		t.Error("an action with code was found unbuilt")
	}
}
