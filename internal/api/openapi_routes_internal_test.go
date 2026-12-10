package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// switchRoots is the first path segment of every fixed route serve answers: the string cases of its
// switch on segs[0].
func switchRoots(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "api.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var roots []string
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "serve" {
			return true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			if ix, ok := sw.Tag.(*ast.IndexExpr); !ok || ix.X.(*ast.Ident).Name != "segs" {
				return true
			}
			for _, c := range sw.Body.List {
				for _, e := range c.(*ast.CaseClause).List {
					if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
						s, _ := strconv.Unquote(bl.Value)
						roots = append(roots, s)
					}
				}
			}
			return true
		})
		return false
	})
	return roots
}

// undocumented is the roots with no path in the document.
func undocumented(paths map[string]any, roots []string) []string {
	var out []string
	for _, r := range roots {
		found := false
		for p := range paths {
			if p == "/rest/"+r || strings.HasPrefix(p, "/rest/"+r+"/") {
				found = true
			}
		}
		if !found {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// Every route the server answers has a path in the OpenAPI document: the fixed routes of serve, the
// routes in the two route tables, and the object routes by their roots.
func TestEveryRouteIsInTheOpenAPIDocument(t *testing.T) {
	b := testbox.New(t)
	paths := BuildOpenAPIFor(b.Registry, "test")["paths"].(doc)
	roots := switchRoots(t)
	if len(roots) < 15 {
		t.Fatalf("read only %d routes from serve: %v", len(roots), roots)
	}
	for r := range extraRoutes {
		roots = append(roots, r)
	}
	for r := range publicRoutes {
		roots = append(roots, r)
	}
	if got := undocumented(paths, roots); len(got) > 0 {
		t.Errorf("routes with no path in the OpenAPI document: %v", got)
	}
	// The control: a route nobody documented is found.
	if got := undocumented(paths, append(slices.Clone(roots), "no-such-route")); !slices.Equal(got, []string{"no-such-route"}) {
		t.Errorf("control: %v", got)
	}
	if _, ok := paths["/rest/system/shell/open"]; !ok {
		t.Error("/rest/system/shell/open is not in the document")
	}
}
