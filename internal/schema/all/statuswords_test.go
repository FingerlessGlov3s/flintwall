package all

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A producer's state words, through their types (A-4030). Every status field declared
// as a state takes a closed list of words. A producer that sends another word has the value removed by
// the core exactly when the service has failed. This test reads every non-test Go file under internal/
// for a map entry or an assignment whose key is the name of a state field, collects the words the
// producer writes there (a string, the text before the first verb of a format, the left side of a
// concatenation, a constant of the same package), and requires each to be accepted by a declared state
// type of that field name. It is a repo-wide test: a new producer is held to it without being listed.

// stateWordsNotStatus lists the files whose writes under a state-like key are not a declared state field
// of the same name, each with the reason. A file listed here is not held by the walk, so the reason must
// be true: the value is free text, or is held in the producer's own struct and mapped before it is sent.
var stateWordsNotStatus = map[string]string{
	"recon/certificate/acme.go":        "the challenge view's state is text about what the challenge waits for, and a challenge's own persisted status",
	"recon/certificate/certificate.go": "an order's persisted status word, not a status field",
	"recon/dhcpd/leases.go":            "the lease table's own state word; leaseFields sends it as status, and TestLeaseStatesFitTheirType holds those",
	"recon/fw/connlog_helper.go":       "the helper's own state, sent as free text",
	"recon/fw/ipdb.go":                 "the IP database's state is one text line of the three databases",
	"recon/ppp/supervisor.go":          "the supervisor's own phase, mapped to the client's status before it is sent",
	"recon/relay/check6.go":            "a route's own state, not a status field",
	"recon/snapshot/snapshot.go":       "a sentence, not a state",
	"recon/tool/ping.go":               "the result column of a probe is text from the network",
	"recon/tool/trace.go":              "the result column of a probe is text from the network",
	"recon/tool/trace_linux.go":        "the result column of a probe is text from the network",
}

type stateWordUse struct {
	file string
	key  string
	word string
}

// stateFilePaths narrows the walk for the files whose state key is shared by many objects ("state", "status"): the
// words such a file writes are held to the types of the objects it produces status for, not to any object's. A file
// not listed is held to the declared types of that name anywhere.
var stateFilePaths = map[string][]string{
	"recon/snmpd/snmpd.go":        {"/system/snmp"},
	"recon/mdns/subsystem.go":     {"/ip/mdns-relay"},
	"recon/lldp/engine.go":        {"/system/lldp/port"},
	"recon/relay/relay.go":        {"/ip/dhcp-relay", "/ipv6/dhcp-relay"},
	"recon/certificate/status.go": {"/system/certificate", "/system/certificate/authority", "/system/certificate/management", "/system/certificate/acme-account"},
	"recon/update/status.go":      {"/system/update", "/system/update/boot-environment"},
	"recon/bird/status.go":        {"/routing/rpki", "/routing/ospf/instance", "/routing/bird"},
	"recon/ha/status.go":          {"/system/ha/vrrp", "/system/ha/status"},
}

var stateTypesByPath = map[string][]schema.Type{}

func stateTypesByName(t *testing.T) map[string][]schema.Type {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]schema.Type{}
	stateName := regexp.MustCompile(`^state$|^status$|-state$`)
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		fields := append([]schema.StatusField{}, o.Status...)
		for _, f := range fields {
			if !stateName.MatchString(f.Name) {
				continue
			}
			switch schema.Unwrap(f.Type).(type) {
			case schema.StateType, schema.EnumType:
				out[f.Name] = append(out[f.Name], schema.Unwrap(f.Type))
				stateTypesByPath[p+" "+f.Name] = append(stateTypesByPath[p+" "+f.Name], schema.Unwrap(f.Type))
			}
		}
	}
	return out
}

func stateWordUses(t *testing.T, names map[string][]schema.Type) []stateWordUse {
	root := filepath.Join("..", "..")
	var uses []stateWordUse
	fset := token.NewFileSet()
	type pkg struct {
		files  map[string]*ast.File
		consts map[string]string
	}
	pkgs := map[string]*pkg{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		// Producers of status are the reconcilers. Other packages hold their own states (a commit's
		// result, an update's preflight) that are not a status field's.
		if !strings.Contains(filepath.ToSlash(p), "/recon/") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return nil
		}
		dir := filepath.Dir(p)
		pk := pkgs[dir]
		if pk == nil {
			pk = &pkg{files: map[string]*ast.File{}, consts: map[string]string{}}
			pkgs[dir] = pk
		}
		pk.files[p] = f
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST && g.Tok != token.VAR {
				continue
			}
			for _, sp := range g.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if s, ok := stringLit(vs.Values[i], nil); ok {
							pk.consts[n.Name] = s
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, pk := range pkgs {
		for p, f := range pk.files {
			ast.Inspect(f, func(n ast.Node) bool {
				var key string
				var val ast.Expr
				switch x := n.(type) {
				case *ast.KeyValueExpr:
					if b, ok := x.Key.(*ast.BasicLit); ok && b.Kind == token.STRING {
						key, _ = strconv.Unquote(b.Value)
						val = x.Value
					} else if id, ok := x.Key.(*ast.Ident); ok {
						key, val = kebab(id.Name), x.Value
					}
				case *ast.AssignStmt:
					if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
						if sel, ok := x.Lhs[0].(*ast.SelectorExpr); ok {
							key, val = kebab(sel.Sel.Name), x.Rhs[0]
						} else if ix, ok := x.Lhs[0].(*ast.IndexExpr); ok {
							if b, ok := ix.Index.(*ast.BasicLit); ok && b.Kind == token.STRING {
								key, _ = strconv.Unquote(b.Value)
								val = x.Rhs[0]
							}
						}
					}
				}
				if val == nil || names[key] == nil {
					return true
				}
				if s, ok := stringLit(val, pk.consts); ok && s != "" {
					uses = append(uses, stateWordUse{file: filepath.ToSlash(p), key: key, word: s})
				}
				return true
			})
		}
	}
	sort.Slice(uses, func(i, j int) bool {
		return uses[i].file+uses[i].key+uses[i].word < uses[j].file+uses[j].key+uses[j].word
	})
	return uses
}

// stringLit returns the text a string expression starts with: a literal, a constant of the package, the
// text before the first verb of a Sprintf format, or the left side of a concatenation.
func stringLit(e ast.Expr, consts map[string]string) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			return s, err == nil
		}
	case *ast.Ident:
		if consts != nil {
			s, ok := consts[x.Name]
			return s, ok
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return stringLit(x.X, consts)
		}
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" && len(x.Args) > 0 {
			s, ok := stringLit(x.Args[0], consts)
			if !ok {
				return "", false
			}
			if i := strings.IndexByte(s, '%'); i >= 0 {
				s = s[:i]
			}
			return s, true
		}
	}
	return "", false
}

// acceptsPrefix says a word, or a text that starts with it, fits the type: a state word alone, or with
// Detail a word followed by text. A text cut at a verb ("failed: ") fits when the type takes details.
func acceptsWord(t schema.Type, w string) bool {
	if schema.CheckStatusValue(t, w) == nil {
		return true
	}
	st, ok := t.(schema.StateType)
	if !ok || !st.Detail {
		return false
	}
	return schema.CheckStatusValue(st, w+"x") == nil || schema.CheckStatusValue(st, strings.TrimRight(w, " :")+" x") == nil
}

// T-STATUS-1.
func TestEveryProducersStateWordFitsItsType(t *testing.T) {
	names := stateTypesByName(t)
	uses := stateWordUses(t, names)
	if len(uses) < 100 {
		t.Fatalf("the walk found only %d state words in producers; it has stopped reading them", len(uses))
	}
	for _, u := range uses {
		if _, skip := stateWordsNotStatus[strings.TrimPrefix(u.file, "../../")]; skip {
			continue
		}
		ok := false
		types := names[u.key]
		if paths, narrowed := stateFilePaths[strings.TrimPrefix(u.file, "../../")]; narrowed {
			types = nil
			for _, p := range paths {
				types = append(types, stateTypesByPath[p+" "+u.key]...)
			}
		}
		for _, st := range types {
			if acceptsWord(st, u.word) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("%s writes %q under %q: no declared state of that name takes it (the core would remove the field)", u.file, u.word, u.key)
		}
	}
}

// kebab writes a Go field name the way a status field is named: IPCPState is ipcp-state.
func kebab(n string) string {
	var b strings.Builder
	for i, r := range n {
		upper := r >= 'A' && r <= 'Z'
		if upper && i > 0 {
			prev := rune(n[i-1])
			nextLower := i+1 < len(n) && n[i+1] >= 'a' && n[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= 'A' && prev <= 'Z' && nextLower {
				b.WriteByte('-')
			}
		}
		if upper {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// The control: the words the review found do not fit, and the words that replaced them do.
func TestStateWordWalkRejectsWhatItShould(t *testing.T) {
	names := stateTypesByName(t)
	for _, c := range []struct {
		key, word string
		fits      bool
	}{
		{"state", "socket stopped: no route", false},
		{"state", "failed: socket stopped: no route", true},
		{"state", "not running", false},
		{"state", "not-running", true},
		{"state", "up Established", false},
		{"status", "registered", true},
		{"status", "released", true},
	} {
		ok := false
		for _, st := range names[c.key] {
			if acceptsWord(st, c.word) {
				ok = true
			}
		}
		if ok != c.fits {
			t.Errorf("%s %q: fits is %v, want %v", c.key, c.word, ok, c.fits)
		}
	}
	for file, why := range stateWordsNotStatus {
		if why == "" {
			t.Errorf("%s is excused without a reason", file)
		}
	}
}
