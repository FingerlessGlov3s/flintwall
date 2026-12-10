package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// completes says Tab after line offers w.
func completes(s *session, line, w string) bool {
	_, got := s.Complete(line)
	return contains(got, w)
}

// Every keyword of the table is offered by Tab where it applies, and a word that is not in the table is not.
func TestKeywordsAreCompleted(t *testing.T) {
	_, s := setup(t)
	at := map[string]string{"print": "/test/link print ", "monitor": "/test/link monitor "}
	for cmd, ks := range commandKeywords {
		if cmd == "action-file" {
			continue
		}
		prefix := at[cmd]
		if prefix == "" {
			prefix = "/" + cmd + " "
		}
		for _, k := range ks {
			if k.Path || k.Hint || k.Sub != "" {
				continue
			}
			if cmd == "print" && k.Word == "kernel" {
				// Only a menu with a kernel view offers it.
				if completes(s, prefix, "kernel") {
					t.Error("print offers kernel on a menu with no kernel view")
				}
				continue
			}
			if !completes(s, prefix, k.Word) {
				t.Errorf("Tab after %q does not offer %q", prefix, k.Word)
			}
			for _, v := range k.Values {
				if !completes(s, prefix+k.Word, k.Word+v) {
					t.Errorf("Tab after %q%s does not offer the value %q", prefix, k.Word, v)
				}
			}
			// The partial word completes too.
			if !completes(s, prefix+k.Word[:1], k.Word) {
				t.Errorf("Tab after %q%s does not offer %q", prefix, k.Word[:1], k.Word)
			}
		}
		// After a verb, its own words, and the ones that follow any verb.
		for _, v := range ks {
			if !v.Verb {
				continue
			}
			for _, k := range ks {
				if (k.Sub == v.Word || k.Sub == "*") && !completes(s, prefix+v.Word+" ", k.Word) {
					t.Errorf("Tab after %q%s  does not offer %q", prefix, v.Word, k.Word)
				}
			}
		}
	}
	// Controls: words the parsers reject are not offered, and a word the table has under another command is
	// not offered here.
	for _, line := range []string{"/export ", "/commit ", "/test/link print "} {
		for _, bogus := range []string{"bogus", "show-secretz", "verbos"} {
			if completes(s, line, bogus) {
				t.Errorf("Tab after %q offers %q, which no parser accepts", line, bogus)
			}
		}
	}
	if completes(s, "/export ", "confirm=") || completes(s, "/commit ", "show-secrets") {
		t.Error("a keyword of one command was offered for another")
	}
	if !completes(s, "/commit max-impact=", "max-impact=flap") || completes(s, "/commit max-impact=", "max-impact=bogus") {
		t.Error("max-impact values")
	}
}

// The owner's bug: /export then Tab showed nothing.
func TestExportTab(t *testing.T) {
	_, s := setup(t)
	for _, line := range []string{"/export ", "/test/route export "} {
		for _, w := range []string{"verbose", "terse", "json", "show-secrets", "candidate"} {
			if !completes(s, line, w) {
				t.Errorf("Tab after %q does not offer %q", line, w)
			}
		}
	}
	if !completes(s, "/export /te", "/test") {
		t.Error("a path argument is not completed")
	}
	if !completes(s, "/export show-secrets ", "verbose") {
		t.Error("after one word the others are still offered")
	}
	// ? lists each with a line, and says show-secrets needs a permission.
	out := s.ok("/export ?")
	for _, w := range []string{"verbose", "terse", "json", "show-secrets", "candidate", "/<menu>", "backup-secrets"} {
		if !strings.Contains(out, w) {
			t.Errorf("/export ? lacks %q:\n%s", w, out)
		}
	}
	if out := s.ok("/test/route export ?"); !strings.Contains(out, "show-secrets") {
		t.Errorf("? at a menu:\n%s", out)
	}
	if out := s.ok("/import ?"); !strings.Contains(out, "mode=") || !strings.Contains(out, "merge") {
		t.Errorf("/import ?:\n%s", out)
	}
}

// export takes a menu path, as the words ? and Tab list it, and refuses a menu that is not there.
func TestExportPathArgument(t *testing.T) {
	_, s := setup(t)
	sub := s.ok("/export /test/route")
	if strings.Contains(sub, "/test/link") || !strings.Contains(sub, "/test/route add") {
		t.Errorf("/export /test/route:\n%s", sub)
	}
	if code, msg := s.code("/export /test/nope"); code == ExitOK || !strings.Contains(msg, "no menu") {
		t.Errorf("a menu that is not there: %d %q", code, msg)
	}
	if code, msg := s.code("/export bogus"); code == ExitOK || !strings.Contains(msg, "show-secrets") {
		t.Errorf("an unknown word names the words: %d %q", code, msg)
	}
	// Positive control for the one above: the table's own words are accepted by the parser.
	for _, k := range commandKeywords["export"] {
		if k.Path || k.Hint || k.Word == "show-secrets" {
			continue
		}
		line := "/export " + k.Word
		if k.Word == "passphrase=" {
			line = "/export json passphrase=a-test-passphrase-0042" // it goes with json, and a value asks nothing
		}
		if code, msg := s.code(line); code != ExitOK {
			t.Errorf("/export %s is in the table but the parser refuses it: %q", k.Word, msg)
		}
	}
	// show-secrets with no terminal asks nothing; a user without the permission is refused by the core, which is
	// not decided here, so only that the word is not a usage error.
	if _, msg := s.code("/export show-secrets"); strings.Contains(msg, "export takes") {
		t.Errorf("show-secrets is refused as a word: %q", msg)
	}
}

// printWords are the words print takes: each in the table is accepted by the parser.
func TestPrintKeywordsParse(t *testing.T) {
	_, s := setup(t)
	o := s.s.Objects["/test/link"]
	for _, k := range commandKeywords["print"] {
		w := k.Word
		switch w {
		case "where", "kernel":
			continue
		case "sort=":
			w += "name"
		case "proplist=":
			w += "name"
		case "interval=":
			w += "2s"
		}
		if _, err := s.parsePrint(o, []string{w}); err != nil {
			t.Errorf("print %s is in the table but the parser refuses it: %v", w, err)
		}
	}
	if _, err := s.parsePrint(o, []string{"bogus"}); err == nil {
		t.Error("the control: the parser accepted a word that is not in the table")
	}
}

// Each parser's own words are in the table: a word added to a parser and not listed fails here, so Tab and ? cannot drift
// from what the parser accepts.
func TestParserWordsAreInTheTable(t *testing.T) {
	parsers := map[string]struct{ file, fn string }{
		"export":    {"print.go", "export"},
		"print":     {"print.go", "parsePrint"},
		"commit":    {"rootcmds.go", "commit"},
		"diff":      {"rootcmds.go", "diff"},
		"history":   {"rootcmds.go", "historyCmd"},
		"rollback":  {"rootcmds.go", "rollback"},
		"safe-mode": {"rootcmds.go", "safeMode"},
		"candidate": {"rootcmds.go", "candidate"},
		"import":    {"rootcmds.go", "importText"},
		"job":       {"jobs.go", "jobCmd"},
		"monitor":   {"objcmds.go", "monitor"},
	}
	// Words that are not keywords: a status a commit answers with, a field's name, a diff's mark.
	notKeywords := map[string]bool{"applied": true, "ok": true, "no-change": true, "needs-ack": true, "reverted": true, "id": true,
		"singleton": true, "update": true, "y": true, "warning": true}
	word := regexp.MustCompile(`^[a-z][a-z-]*$`)
	fset := token.NewFileSet()
	for cmd, p := range parsers {
		f, err := parser.ParseFile(fset, p.file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		known := map[string]bool{}
		for _, k := range commandKeywords[cmd] {
			known[k.name()] = true
			for _, v := range k.Values {
				known[v] = true
			}
		}
		found := 0
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name.Name != p.fn {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				var lits []*ast.BasicLit
				add := func(e ast.Expr) {
					if l, ok := e.(*ast.BasicLit); ok && l.Kind == token.STRING {
						lits = append(lits, l)
					}
				}
				switch x := n.(type) {
				case *ast.CaseClause:
					for _, e := range x.List {
						ast.Inspect(e, func(m ast.Node) bool {
							if l, ok := m.(*ast.BasicLit); ok && l.Kind == token.STRING {
								lits = append(lits, l)
							}
							return true
						})
					}
				case *ast.BinaryExpr:
					if x.Op == token.EQL || x.Op == token.NEQ {
						add(x.X)
						add(x.Y)
					}
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HasPrefix" || sel.Sel.Name == "CutPrefix" || sel.Sel.Name == "TrimPrefix") && len(x.Args) == 2 {
						add(x.Args[1])
					}
				}
				for _, l := range lits {
					s, err := strconv.Unquote(l.Value)
					if err != nil {
						continue
					}
					for _, part := range strings.SplitN(s, "=", 2) {
						if !word.MatchString(part) || notKeywords[part] {
							continue
						}
						found++
						if !known[part] {
							t.Errorf("%s: %s accepts %q, which the keyword table does not list, so Tab and ? do not offer it", p.file, p.fn, part)
						}
					}
				}
				return true
			})
		}
		if found == 0 {
			t.Errorf("%s: found no words in %s: the scan is stale", p.file, p.fn)
		}
	}
}
