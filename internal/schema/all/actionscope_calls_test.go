package all_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// scopeCallNegatives are the places a test calls an action with the wrong scope on purpose, to see it refused.
// Each is "file:path:action". Empty on purpose: add to it only with the test that proves the refusal.
var scopeCallNegatives = map[string]bool{}

var (
	rowCallRE = regexp.MustCompile(`"(/rest/[a-z0-9/-]*)/"\s*\+\s*[^"+]+?\s*\+\s*"/action/([a-z0-9-]+)"`)
	litCallRE = regexp.MustCompile(`"(/rest/[a-z0-9/-]*)/action/([a-z0-9-]+)"`)
)

// Where the lab tests call an action must agree with its declared scope: a call on a row needs an action that
// is row or either, a call with no row needs object or either (mrt-dump was declared object while its help,
// catalogue and lab test ran it on a table row, and the commit that enforced scopes made the test fail). The
// control: the scan sees a good number of calls of each kind, so an empty scan cannot pass.
func TestLabCallsAgreeWithDeclaredActionScope(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, dir := range []string{"../../../test/net", "../../../test/e2e"} {
		m, _ := filepath.Glob(filepath.Join(dir, "*_test.go"))
		files = append(files, m...)
	}
	if len(files) < 20 {
		t.Fatalf("only %d lab test files found", len(files))
	}
	find := func(path, name string) (*schema.Action, *schema.Object) {
		o := reg.Object(path)
		if o == nil {
			return nil, nil
		}
		for i := range o.Actions {
			if o.Actions[i].Name == name {
				return &o.Actions[i], o
			}
		}
		return nil, o
	}
	rowCalls, objCalls := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, m := range rowCallRE.FindAllStringSubmatch(src, -1) {
			p, name := strings.TrimPrefix(m[1], "/rest"), m[2]
			a, o := find(p, name)
			if a == nil {
				continue // an addon's, a tool's or a view's own handler
			}
			rowCalls++
			if a.Scope == schema.ScopeObject && !(o.Kind == schema.Singleton || o.View) && !scopeCallNegatives[filepath.Base(f)+":"+p+":"+name] {
				t.Errorf("%s calls %s %s on a row, but it is declared object", filepath.Base(f), p, name)
			}
		}
		for _, m := range litCallRE.FindAllStringSubmatch(src, -1) {
			p, name := strings.TrimPrefix(m[1], "/rest"), m[2]
			a, _ := find(p, name)
			if a == nil {
				continue
			}
			objCalls++
			if a.Scope == schema.ScopeRow && !scopeCallNegatives[filepath.Base(f)+":"+p+":"+name] {
				t.Errorf("%s calls %s %s with no row, but it is declared row", filepath.Base(f), p, name)
			}
		}
	}
	if rowCalls < 30 || objCalls < 30 {
		t.Errorf("the scan saw %d row calls and %d object calls: too few to trust", rowCalls, objCalls)
	}
}

// The mrt-dump action runs on a table row and, for main, on no row: it must be declared either.
func TestMRTDumpIsDeclaredEither(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range reg.Object("/routing/table").Actions {
		if a.Name == "mrt-dump" {
			if a.Scope != schema.ScopeEither {
				t.Errorf("mrt-dump scope %q, want either", a.Scope)
			}
			return
		}
	}
	t.Error("no mrt-dump action")
}
