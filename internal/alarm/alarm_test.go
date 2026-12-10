package alarm_test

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

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/schema/all"
)

// root is the module's internal directory.
const root = ".."

type site struct{ where, kind string }

// kinds scans the non-test Go source for alarm kinds: the Kind of an alert (a composite literal with
// Kind and Detail and nothing of an op's), and the first argument of raiseAlarm and RaiseAlarm. A
// kind that is a literal, a literal followed by more (a prefix), a Sprintf with a literal format, or
// a constant is read. One built some other way is returned in dynamic, to be checked by hand.
func kinds(t *testing.T) (found []site, dynamic []string) {
	t.Helper()
	fset := token.NewFileSet()
	consts := map[string]string{}
	var files []*ast.File
	var names []string
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		names = append(names, path)
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
							v, _ := strconv.Unquote(bl.Value)
							consts[n.Name] = v
						}
					}
				}
			}
		}
		return nil
	})
	// prefix reads the literal part a kind starts with, and whether more follows it.
	var prefix func(e ast.Expr) (string, bool, bool)
	prefix = func(e ast.Expr) (string, bool, bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				v, _ := strconv.Unquote(x.Value)
				return v, false, true
			}
		case *ast.Ident:
			if v, ok := consts[x.Name]; ok {
				return v, false, true
			}
		case *ast.SelectorExpr:
			if v, ok := consts[x.Sel.Name]; ok {
				return v, false, true
			}
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				l, _, ok := prefix(x.X)
				if ok {
					return l, true, true
				}
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" && len(x.Args) > 0 {
				if l, _, ok := prefix(x.Args[0]); ok {
					if i := strings.Index(l, "%"); i >= 0 {
						return l[:i], true, true
					}
					return l, false, true
				}
			}
		}
		return "", false, false
	}
	note := func(pos token.Pos, e ast.Expr) {
		where := fset.Position(pos).String()
		l, more, ok := prefix(e)
		if !ok {
			dynamic = append(dynamic, where)
			return
		}
		if more {
			l += "\x00" // a prefix
		}
		found = append(found, site{where, l})
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && (id.Name == "Event" || id.Name == "TypeMeta") {
					return true // a bus event and a type description have a Kind and a Detail too
				}
				var kind ast.Expr
				hasDetail, op := false, false
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if id, ok := kv.Key.(*ast.Ident); ok {
						switch id.Name {
						case "Kind":
							kind = kv.Value
						case "Detail":
							hasDetail = true
						case "Object", "Impact", "Data":
							op = true
						}
					}
				}
				if kind != nil && hasDetail && !op {
					note(x.Pos(), kind)
				}
			case *ast.CallExpr:
				name := ""
				switch fn := x.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				if (name == "raiseAlarm" || name == "RaiseAlarm") && len(x.Args) > 0 {
					note(x.Pos(), x.Args[0])
				}
			}
			return true
		})
	}
	_ = names
	return found, dynamic
}

// Every kind raised in the code is in the list (the list is how /system/health knows its severity,
// object and help). The control, below, is a made-up kind, which must not be found.
func TestEveryRaisedKindIsRegistered(t *testing.T) {
	found, dynamic := kinds(t)
	if len(found) < 60 {
		t.Fatalf("the scan found only %d kinds: it has stopped reading the source", len(found))
	}
	var missing []string
	for _, s := range found {
		k := strings.TrimSuffix(s.kind, "\x00")
		if _, ok := alarm.Lookup(k); !ok {
			missing = append(missing, s.where+": "+strconv.Quote(k))
		}
	}
	if len(missing) > 0 {
		t.Errorf("kinds raised and not in the alarm list:\n%s", strings.Join(missing, "\n"))
	}
	if _, ok := alarm.Lookup("zz-nobody-registered-this"); ok {
		t.Error("control: a made-up kind was found")
	}
	// The kinds built some other way are read by hand: each name here is a place that builds
	// one from a variable, and the kinds it can make are in the list.
	sort.Strings(dynamic)
	allowed := regexp.MustCompile(`(disk/disk\.go|dns/blocklist\.go|fw/aliases\.go|fw/ipdb\.go|trigger/trigger\.go|commit/boot.go|commit/reconcile.go|commit/token.go|recon/update/alerts.go)`)
	for _, d := range dynamic {
		if !allowed.MatchString(filepath.ToSlash(d)) {
			t.Errorf("a kind built from a variable at %s: register what it can make and add the file to this test", d)
		}
	}
}

func TestLookupAndSeverity(t *testing.T) {
	if e, ok := alarm.Lookup("disk-pool:zroot"); !ok || e.Source != "disk" || alarm.RowOf("disk-pool:zroot") != "zroot" {
		t.Errorf("prefix lookup: %+v %v", e, ok)
	}
	// The longest prefix wins: dhcp-server-down: is not dhcp-server-'s help.
	if e, _ := alarm.Lookup("dhcp-server-down:4"); e.Kind != "dhcp-server-down:" {
		t.Errorf("longest prefix: %+v", e)
	}
	if got := alarm.SeverityOf("disk-temperature:S1", ""); got != alarm.Warning {
		t.Errorf("a registered default: %s", got)
	}
	if got := alarm.SeverityOf("disk-temperature:S1", alarm.Critical); got != alarm.Critical {
		t.Errorf("a raise that says: %s", got)
	}
	if got := alarm.SeverityOf("zz-nobody-registered-this", ""); got != alarm.Warning {
		t.Errorf("unregistered: %s", got)
	}
	// One rule (A-5240): the registry's declared severity, else warning; never error by default.
	if got := alarm.SeverityOf("ntp-no-source", ""); got != alarm.Warning {
		t.Errorf("registry warning: %s", got)
	}
	if got := alarm.SeverityOf("ntp-not-running", ""); got != alarm.Error {
		t.Errorf("registry error (control): %s", got)
	}
	if alarm.Rank("loud") != alarm.Rank(alarm.Warning) {
		t.Error("a made-up severity ranks as warning")
	}
	if got := alarm.SeverityOf("disk-temperature:S1", "loud"); got != alarm.Warning {
		t.Errorf("a made-up severity: %s", got)
	}
	if !(alarm.Rank(alarm.Info) < alarm.Rank(alarm.Warning) && alarm.Rank(alarm.Warning) < alarm.Rank(alarm.Error) && alarm.Rank(alarm.Error) < alarm.Rank(alarm.Critical)) {
		t.Error("severities are out of order")
	}
}

// Each entry has what /system/health shows, its object is a path the box has, and no help carries a
// decision or test id: it is read by operators.
func TestEntriesAreComplete(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`\b(A|D|R\d+|T|E|W)-[A-Z0-9]*-?\d+\b`)
	seen := map[string]bool{}
	for _, e := range alarm.Entries() {
		if seen[e.Kind] {
			t.Errorf("%s is listed twice", e.Kind)
		}
		seen[e.Kind] = true
		if !alarm.Valid(e.Severity) || e.Help == "" || e.Source == "" {
			t.Errorf("%s is incomplete: %+v", e.Kind, e)
		}
		if ids.MatchString(e.Help) {
			t.Errorf("%s's help carries an id: %s", e.Kind, e.Help)
		}
		// /system/update is the update area's, not yet in every checkout.
		if e.Object != "" && reg.Object(e.Object) == nil && !strings.HasPrefix(e.Object, "/system/update") && e.Object != "/system/health" {
			t.Errorf("%s points at %s, which the box has no object for", e.Kind, e.Object)
		}
	}
	_ = os.Getenv
}

// A container's alarm is registered by its own name: the catch-all "container-" gives it a text that
// says nothing of what is wrong, and makes the test above pass for a kind nobody registered.
// The control: the catch-all is what a made-up container kind finds.
func TestNoContainerAlarmFallsToTheCatchAll(t *testing.T) {
	found, _ := kinds(t)
	var bad []string
	seen := 0
	for _, s := range found {
		k := strings.TrimSuffix(s.kind, "\x00")
		if !strings.HasPrefix(k, "container-") || k == "container-" {
			continue // "container-" is the state a status row is in, which the two kinds below make
		}
		seen++
		if e, ok := alarm.Lookup(k); !ok || e.Kind == "container-" {
			bad = append(bad, s.where+": "+strconv.Quote(k))
		}
	}
	if seen == 0 {
		t.Fatal("the scan found no container alarm: it has stopped reading the source")
	}
	if len(bad) > 0 {
		t.Errorf("container alarms with no entry of their own:\n%s", strings.Join(bad, "\n"))
	}
	for _, k := range []string{"container-failed:x", "container-image-missing:x"} {
		if e, ok := alarm.Lookup(k); !ok || e.Kind == "container-" {
			t.Errorf("%s has no entry of its own", k)
		}
	}
	if e, ok := alarm.Lookup("container-zz-made-up"); !ok || e.Kind != "container-" {
		t.Errorf("control: %+v %v", e, ok)
	}
}
