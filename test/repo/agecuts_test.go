package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// And its shared cause (A-4080, A-4086): a cut that removes what an operator kept because the wall clock
// says it is old asks the clock guard (internal/clockguard), as every one must, so a clock that stepped forward, or
// was found far ahead at the core's start, holds them all. The guard's own hold is stored on disk, so a restart does
// not forget it, and one repo test holds every instance to it: the cuts are listed here with where they ask, and a
// function the scan finds that removes something, reads a clock and speaks of retention, and is on neither list,
// fails the test, so a new cut is registered, or exempted with its reason, when it is written.

// guardedCuts are the age cuts, by file and function, and the word each must hold to count as asking the guard: a call of
// the guard's AllowFrom or Allow, or for the audit log the gate the engine fills with it.
var guardedCuts = []struct{ file, fn, asks string }{
	{"internal/recon/dhcpd/forensic.go", "pruneForensic", "AllowFrom"},
	{"internal/recon/fw/connlog.go", "Prune", "AllowFrom"},
	{"internal/recon/snapshot/snapshot.go", "retain", "AllowFrom"},
	{"internal/recon/tool/capture.go", "sweepCaptures", "AllowFrom"},
	{"internal/commit/settings.go", "historyKeepFrom", "AllowFrom"},
	{"internal/commit/candidate.go", "expireCandidates", "AllowFrom"},
	{"internal/store/audit_seg.go", "Prune", "AgeGate"},
}

// notAgeCuts are functions the scan finds that remove or drop things and read a clock, with why they are not a
// retention by the wall clock. The reason is written out, three words or more.
var notAgeCuts = map[string]string{
	"internal/ha/replica/rotate.go:pruneDiverged": "keeps the newest few files by number, whatever their time, and never asks an age",
	"internal/ha/replica/runtime.go:Receive":      "an entry's end is counted from the box's own clock on receipt, and is the owner's expiry, not a retention",
	"internal/upload/upload.go:SweepParts":        "removes only the part file of an unfinished upload, never a kept file, and a clock far ahead costs a re-upload, not data",
	"internal/store/secrets.go:CollectGarbage":    "removes only secrets nothing refers to, and the age is the grace for a reference just made",
}

func TestEveryAgeCutAsksTheClockGuard(t *testing.T) {
	type fn struct {
		file, name string
		body       *ast.BlockStmt
	}
	var all []fn
	ageName := regexp.MustCompile(`(?i)(retention|keep|cutoff|expire|expir|maxage|older|stale|prune|sweep|evict)`)
	found := map[string]bool{}
	for _, top := range []string{"internal", "cmd"} {
		filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/clockguard/") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				t.Errorf("%s: %v", rel, err)
				return nil
			}
			for _, dc := range f.Decls {
				fd, ok := dc.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				all = append(all, fn{rel, fd.Name.Name, fd.Body})
				var clock, rm, named bool
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						switch x.Sel.Name {
						case "Since", "Until":
							if id, ok := x.X.(*ast.Ident); ok && id.Name == "time" {
								clock = true
							}
						case "Sub", "Before", "After":
							clock = true
						case "Remove", "RemoveAll", "Delete", "Destroy", "Prune":
							rm = true
						}
						if ageName.MatchString(x.Sel.Name) {
							named = true
						}
					case *ast.BasicLit:
						if x.Kind == token.STRING && x.Value == `"destroy"` {
							rm = true
						}
					case *ast.Ident:
						if ageName.MatchString(x.Name) {
							named = true
						}
					}
					return true
				})
				if clock && rm && named {
					found[rel+":"+fd.Name.Name] = true
				}
			}
			return nil
		})
	}
	listed := map[string]bool{}
	for _, c := range guardedCuts {
		key := c.file + ":" + c.fn
		listed[key] = true
		var body *ast.BlockStmt
		for _, f := range all {
			if f.file == c.file && f.name == c.fn {
				body = f.body
			}
		}
		if body == nil {
			t.Errorf("%s: the age cut %s is gone: update the list", c.file, c.fn)
			continue
		}
		asks := false
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				asks = asks || x.Sel.Name == c.asks
			case *ast.Ident:
				asks = asks || x.Name == c.asks
			}
			return true
		})
		if !asks {
			t.Errorf("%s: %s cuts by age and does not ask the clock guard (%s)", c.file, c.fn, c.asks)
		}
	}
	// The audit log asks through the gate, which the engine fills with the guard.
	if b, err := os.ReadFile(filepath.Join(root, "internal/commit/engine.go")); err != nil || !strings.Contains(string(b), `e.clk.Allow("the audit log"`) {
		t.Error("the audit log's age gate is not the clock guard's")
	}
	for k, why := range notAgeCuts {
		listed[k] = true
		if len(strings.Fields(why)) < 3 {
			t.Errorf("%s: the reason is too short to be one", k)
		}
	}
	for k := range found {
		if !listed[k] {
			t.Errorf("%s removes something, reads a clock and speaks of retention, and is neither a guarded cut nor listed as not one: ask the clock guard (internal/clockguard) or list it with the reason", k)
		}
	}
	for k := range notAgeCuts {
		if !found[k] {
			t.Errorf("%s is listed as not an age cut and the scan no longer finds it: drop it from the list", k)
		}
	}
}
