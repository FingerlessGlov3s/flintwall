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
	"strings"
	"testing"
)

// A-3940, A-4000: the engine builds compile's input for configs that are not the running one
// (a dry run, a lockout or stale-address check, an effective view, an action's candidate), and tells
// each subsystem through Effective.Running (wan.Build.Running and the running argument of Feeds for
// the dynamic layer). Desired, Prepare, Contribute and Feeds keep nothing on their receiver, and act on
// nothing through it, unless the build is the running one: a write to the receiver's state, or a call
// on it that changes state, must sit under a check of the flag. The check follows the methods they
// call on the receiver, in the same package, so a helper that keeps state counts as the caller's. A
// write that keeps only what is read from the kernel or the clock, whatever the config, may stay with a
// `running-state:` comment on its line or the line above giving the reason in three words or more.
//
// A static check of every implementation, so a new subsystem is held to it as it is written. The
// subsystems this branch fixed also have tests that build for a second config between two builds of
// the first and read what their loops read (see the A-4000 to A-4009 rows).

// buildRoot is a method the engine calls while it builds for a config: its name, and a word its
// parameter list must hold.
var buildRoots = []struct{ name, param string }{
	{"Desired", "schema.Effective"},
	{"Prepare", "schema.Effective"},
	{"Contribute", "wan.Build"},
	{"Contribute", "*Build"},
	{"Feeds", "schema.Config"},
}

var runningReason = regexp.MustCompile(`running-state: \S+( \S+){2,}`)

// stateCalls are method names that change what they are called on, from outside the package: an
// atomic's Store, a map's Delete, a channel-less publish.
var stateCalls = map[string]bool{"Store": true, "Swap": true, "CompareAndSwap": true, "Add": true, "Delete": true,
	"Clear": true, "Set": true, "Reset": true, "Close": true}

// lockCalls are taken for a lock, never followed.
var lockCalls = map[string]bool{"Lock": true, "Unlock": true, "RLock": true, "RUnlock": true, "TryLock": true, "Load": true}

type runPkg struct {
	fset    *token.FileSet
	methods map[string][]*ast.FuncDecl     // by name, every type's
	lines   map[string][]string            // file name -> lines
	fields  map[string]map[string]ast.Expr // struct type -> field -> its type
	types   map[string]bool                // every type the package declares
}

type keptWrite struct {
	pos  token.Position
	root string // Type.Method the engine calls
	what string
}

func loadRunPkg(t *testing.T, dir string) *runPkg {
	t.Helper()
	p := &runPkg{fset: token.NewFileSet(), methods: map[string][]*ast.FuncDecl{}, lines: map[string][]string{},
		fields: map[string]map[string]ast.Expr{}, types: map[string]bool{}}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range ents {
		n := en.Name()
		if en.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		path := filepath.Join(dir, n)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(p.fset, path, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		p.lines[p.fset.Position(f.Pos()).Filename] = strings.Split(string(src), "\n")
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv != nil && fd.Body != nil {
				p.methods[fd.Name.Name] = append(p.methods[fd.Name.Name], fd)
			}
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, sp := range gd.Specs {
				ts := sp.(*ast.TypeSpec)
				p.types[ts.Name.Name] = true
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				fm := map[string]ast.Expr{}
				for _, fl := range st.Fields.List {
					for _, n := range fl.Names {
						fm[n.Name] = fl.Type
					}
					if len(fl.Names) == 0 { // embedded: its name is its type's
						if n := typeText(fl.Type); n != "" {
							fm[n[strings.LastIndexAny(n, ".*")+1:]] = fl.Type
						}
					}
				}
				p.fields[ts.Name.Name] = fm
			}
		}
	}
	return p
}

func recvName(fd *ast.FuncDecl) string {
	if len(fd.Recv.List) == 0 || len(fd.Recv.List[0].Names) == 0 {
		return ""
	}
	return fd.Recv.List[0].Names[0].Name
}

func recvType(fd *ast.FuncDecl) string {
	if len(fd.Recv.List) == 0 {
		return ""
	}
	x := fd.Recv.List[0].Type
	if s, ok := x.(*ast.StarExpr); ok {
		x = s.X
	}
	if id, ok := x.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// rootIdent is the identifier an expression starts from: s in s.a.b[k].c.
func rootIdent(x ast.Expr) string {
	for {
		switch v := x.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			x = v.X
		case *ast.IndexExpr:
			x = v.X
		case *ast.StarExpr:
			x = v.X
		case *ast.ParenExpr:
			x = v.X
		case *ast.CallExpr:
			x = v.Fun
		default:
			return ""
		}
	}
}

// isField says x is a field reached from the receiver, not the receiver itself.
func isField(x ast.Expr, recv string) bool {
	if recv == "" || recv == "_" {
		return false
	}
	_, ident := x.(*ast.Ident)
	return !ident && rootIdent(x) == recv
}

// mentionsRunning says a condition reads the flag, or a name that was given it.
func mentionsRunning(x ast.Expr, flags map[string]bool) (yes, negated bool) {
	if u, ok := x.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		y, _ := mentionsRunning(u.X, flags)
		return y, true
	}
	ast.Inspect(x, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.SelectorExpr:
			if v.Sel.Name == "Running" {
				yes = true
			}
		case *ast.Ident:
			if flags[v.Name] {
				yes = true
			}
		}
		return !yes
	})
	return yes, false
}

// terminates says a block ends in a return (or a panic), so what follows an if with it runs only
// when the condition was false.
func terminates(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	switch s := b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		if c, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}

type runWalker struct {
	p       *runPkg
	root    string
	out     []keptWrite
	visited map[*ast.FuncDecl]bool
	// recvT is the receiver type of the method being walked.
	recvT string
}

func deref(t ast.Expr) ast.Expr {
	for {
		switch v := t.(type) {
		case *ast.StarExpr:
			t = v.X
		case *ast.ParenExpr:
			t = v.X
		default:
			return t
		}
	}
}

// typeOf is the declared type of an expression rooted at the receiver, as far as the package's own
// struct declarations say, or nil where they don't.
func (w *runWalker) typeOf(x ast.Expr, recv string) ast.Expr {
	switch v := x.(type) {
	case *ast.Ident:
		if v.Name == recv {
			return &ast.Ident{Name: w.recvT}
		}
	case *ast.ParenExpr:
		return w.typeOf(v.X, recv)
	case *ast.StarExpr:
		return w.typeOf(v.X, recv)
	case *ast.SelectorExpr:
		t, ok := deref(w.typeOf(v.X, recv)).(*ast.Ident)
		if !ok {
			return nil
		}
		return w.p.fields[t.Name][v.Sel.Name]
	case *ast.IndexExpr:
		switch t := deref(w.typeOf(v.X, recv)).(type) {
		case *ast.MapType:
			return t.Value
		case *ast.ArrayType:
			return t.Elt
		}
	}
	return nil
}

func (w *runWalker) excused(pos token.Pos) bool {
	ps := w.p.fset.Position(pos)
	lines := w.p.lines[ps.Filename]
	if ps.Line-1 < len(lines) && runningReason.MatchString(lines[ps.Line-1]) {
		return true
	}
	return ps.Line-2 >= 0 && ps.Line-2 < len(lines) && runningReason.MatchString(lines[ps.Line-2])
}

func (w *runWalker) report(pos token.Pos, what string) {
	if w.excused(pos) {
		return
	}
	w.out = append(w.out, keptWrite{pos: w.p.fset.Position(pos), root: w.root, what: what})
}

// fn walks a method's body. recv is its receiver's name, flags the names that hold the build's flag.
func (w *runWalker) fn(fd *ast.FuncDecl, guarded bool) {
	if w.visited[fd] {
		return
	}
	w.visited[fd] = true
	was := w.recvT
	w.recvT = recvType(fd)
	defer func() { delete(w.visited, fd); w.recvT = was }()
	flags := map[string]bool{}
	for _, f := range fd.Type.Params.List {
		for _, n := range f.Names {
			if n.Name == "running" || n.Name == "keep" {
				flags[n.Name] = true
			}
		}
	}
	w.block(fd.Body.List, recvName(fd), flags, guarded)
}

func (w *runWalker) block(list []ast.Stmt, recv string, flags map[string]bool, guarded bool) {
	for _, st := range list {
		if ifs, ok := st.(*ast.IfStmt); ok {
			if ifs.Init != nil {
				w.stmt(ifs.Init, recv, flags, guarded)
			}
			// `if running && x.load(c)`: what follows the && runs for the running build alone.
			if be, ok := ifs.Cond.(*ast.BinaryExpr); ok && be.Op == token.LAND {
				y, n := mentionsRunning(be.X, flags)
				w.expr(be.X, recv, flags, guarded)
				w.expr(be.Y, recv, flags, guarded || y && !n)
			} else {
				w.expr(ifs.Cond, recv, flags, guarded)
			}
			yes, neg := mentionsRunning(ifs.Cond, flags)
			w.block(ifs.Body.List, recv, flags, guarded || yes && !neg)
			if ifs.Else != nil {
				w.block([]ast.Stmt{ifs.Else}, recv, flags, guarded || yes && neg)
			}
			if yes && neg && terminates(ifs.Body) {
				guarded = true // `if !running { return }`: the rest runs for the running build alone
			}
			continue
		}
		w.stmt(st, recv, flags, guarded)
	}
}

func (w *runWalker) stmt(st ast.Stmt, recv string, flags map[string]bool, guarded bool) {
	switch s := st.(type) {
	case *ast.AssignStmt:
		for _, r := range s.Rhs {
			w.expr(r, recv, flags, guarded)
		}
		for i, l := range s.Lhs {
			if !guarded && isField(l, recv) {
				w.report(l.Pos(), "writes "+exprText(l))
			}
			// x := e.Running (or a value made from it) holds the flag
			if id, ok := l.(*ast.Ident); ok && i < len(s.Rhs) && len(s.Lhs) == len(s.Rhs) {
				if yes, neg := mentionsRunning(s.Rhs[i], flags); yes && !neg {
					flags[id.Name] = true
				}
			}
		}
	case *ast.IncDecStmt:
		if !guarded && isField(s.X, recv) {
			w.report(s.X.Pos(), "writes "+exprText(s.X))
		}
	case *ast.BlockStmt:
		w.block(s.List, recv, flags, guarded)
	case *ast.ForStmt:
		if s.Init != nil {
			w.stmt(s.Init, recv, flags, guarded)
		}
		if s.Post != nil {
			w.stmt(s.Post, recv, flags, guarded)
		}
		w.block(s.Body.List, recv, flags, guarded)
	case *ast.RangeStmt:
		w.expr(s.X, recv, flags, guarded)
		w.block(s.Body.List, recv, flags, guarded)
	case *ast.SwitchStmt:
		if s.Init != nil {
			w.stmt(s.Init, recv, flags, guarded)
		}
		for _, c := range s.Body.List {
			w.block(c.(*ast.CaseClause).Body, recv, flags, guarded)
		}
	case *ast.TypeSwitchStmt:
		for _, c := range s.Body.List {
			w.block(c.(*ast.CaseClause).Body, recv, flags, guarded)
		}
	case *ast.SelectStmt:
		for _, c := range s.Body.List {
			w.block(c.(*ast.CommClause).Body, recv, flags, guarded)
		}
	case *ast.IfStmt:
		w.block([]ast.Stmt{s}, recv, flags, guarded)
	case *ast.ExprStmt:
		w.expr(s.X, recv, flags, guarded)
	case *ast.DeferStmt:
		w.expr(s.Call, recv, flags, guarded)
	case *ast.GoStmt:
		w.expr(s.Call, recv, flags, guarded)
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			w.expr(r, recv, flags, guarded)
		}
	case *ast.DeclStmt, *ast.BranchStmt, *ast.EmptyStmt, *ast.LabeledStmt, *ast.SendStmt:
	}
}

// expr looks for calls in an expression: a builtin that changes a field, a state call on a field,
// and a method of this package called on the receiver or one of its fields, which is followed.
func (w *runWalker) expr(x ast.Expr, recv string, flags map[string]bool, guarded bool) {
	if x == nil {
		return
	}
	ast.Inspect(x, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			// A closure made here runs later, or now: either way it is part of the build.
			w.block(fl.Body.List, recv, flags, guarded)
			return false
		}
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := c.Fun.(*ast.Ident); ok && (id.Name == "delete" || id.Name == "clear") && len(c.Args) > 0 {
			if !guarded && isField(c.Args[0], recv) {
				w.report(c.Pos(), id.Name+" on "+exprText(c.Args[0]))
			}
			return true
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || recv == "" || rootIdent(sel.X) != recv {
			return true
		}
		name := sel.Sel.Name
		if lockCalls[name] || w.excused(c.Pos()) {
			return true // a call with a reason on its line or above is not followed
		}
		fds := w.p.methods[name]
		// Where the package's declarations give the type called on, only that type's method is
		// followed; a type from elsewhere is not followed; with no type known, every method of the name.
		switch t := deref(w.typeOf(sel.X, recv)).(type) {
		case nil:
		case *ast.Ident:
			var own []*ast.FuncDecl
			if w.p.types[t.Name] {
				for _, fd := range fds {
					if recvType(fd) == t.Name {
						own = append(own, fd)
					}
				}
			}
			fds = own
		default:
			fds = nil
		}
		if len(fds) == 0 {
			if stateCalls[name] && !guarded && isField(sel.X, recv) {
				w.report(c.Pos(), "calls "+exprText(sel.X)+"."+name)
			}
			return true
		}
		for _, fd := range fds {
			w.fn(fd, guarded)
		}
		return true
	})
}

func exprText(x ast.Expr) string {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprText(v.X) + "." + v.Sel.Name
	case *ast.IndexExpr:
		return exprText(v.X) + "[…]"
	case *ast.StarExpr:
		return "*" + exprText(v.X)
	case *ast.ParenExpr:
		return exprText(v.X)
	case *ast.CallExpr:
		return exprText(v.Fun) + "()"
	}
	return "?"
}

func paramText(fd *ast.FuncDecl) string {
	var b strings.Builder
	for _, f := range fd.Type.Params.List {
		b.WriteString(typeText(f.Type) + ",")
	}
	return b.String()
}

func typeText(x ast.Expr) string {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.StarExpr:
		return "*" + typeText(v.X)
	case *ast.SelectorExpr:
		return typeText(v.X) + "." + v.Sel.Name
	}
	return ""
}

// keptByBuilds lists, for one package, every write a build makes to kept state without the flag.
func keptByBuilds(t *testing.T, dir string) []keptWrite {
	p := loadRunPkg(t, dir)
	var out []keptWrite
	for _, r := range buildRoots {
		for _, fd := range p.methods[r.name] {
			if !strings.Contains(paramText(fd), r.param) {
				continue
			}
			w := &runWalker{p: p, root: recvType(fd) + "." + fd.Name.Name, visited: map[*ast.FuncDecl]bool{}}
			w.fn(fd, false)
			out = append(out, w.out...)
		}
	}
	return out
}

// The detector can fail, and passes what it should: a fixture package with each shape.
func TestRunningBuildDetector(t *testing.T) {
	dir := t.TempDir()
	src := `package x

import "flintwall.org/flintwall/internal/schema"

type S struct{ last, n int; m map[string]int; h helper; v interface{ Store(int) } }
type helper struct{ x int }

func (h *helper) note(v int) { h.x = v }

func (h *helper) change() bool { h.x++; return true }

// bare: three kept writes, one through a helper on a field, one through an atomic.
func (s *S) Desired(e *schema.Effective) (any, error) {
	s.last = 1
	s.h.note(2)
	s.v.Store(3)
	return nil, nil
}

// guarded every way the rule takes.
func (s *S) Prepare(_ any, e *schema.Effective) {
	if e.Running {
		s.last = 1
	}
	keep := e.Running
	if keep {
		s.h.note(1)
	}
	s.store(e.Running)
	if e.Running && s.h.change() {
		s.n = 1
	}
	// running-state: what the kernel holds, whatever the config
	s.h.note(4)
	n := 0
	n++
	s.m2(n)
	if !e.Running {
		return
	}
	s.n++
	delete(s.m, "a")
}

func (s *S) store(keep bool) {
	if keep {
		s.last = 2
	}
}

func (s *S) m2(int) {
	// running-state: what the kernel holds now, whatever the config
	s.n = 0
	s.last = 3
}
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := keptByBuilds(t, dir)
	var what []string
	for _, k := range got {
		what = append(what, k.root+": "+k.what)
	}
	sort.Strings(what)
	want := []string{"S.Desired: calls s.v.Store", "S.Desired: writes h.x", "S.Desired: writes s.last", "S.Prepare: writes s.last"}
	if strings.Join(what, "|") != strings.Join(want, "|") {
		t.Fatalf("the detector found\n  %s\nwant\n  %s", strings.Join(what, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestBuildsForAConfigNotRunningKeepNothing(t *testing.T) {
	var dirs []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			dirs = append(dirs, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	roots := 0
	for _, dir := range dirs {
		p := loadRunPkg(t, dir)
		for _, r := range buildRoots {
			for _, fd := range p.methods[r.name] {
				if strings.Contains(paramText(fd), r.param) {
					roots++
				}
			}
		}
		for _, k := range keptByBuilds(t, dir) {
			rel, _ := filepath.Rel(root, k.pos.Filename)
			t.Errorf("%s:%d: %s %s while building for any config; keep it only when the build is the running one (Effective.Running), or say why with a running-state: comment",
				filepath.ToSlash(rel), k.pos.Line, k.root, k.what)
		}
	}
	// Every subsystem's Desired is a root: a walk that found few would be looking in the wrong place.
	if roots < 50 {
		t.Fatalf("only %d build methods found", roots)
	}
}
