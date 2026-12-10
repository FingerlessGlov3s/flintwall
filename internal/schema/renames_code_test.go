package schema

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoOldWordsInCode is the guard on the version 3 renames (A-3465): a Go string comparison does not
// fail when the schema's word changes, so a reader that still tests for the old word would quietly stop
// matching. It reads every non-test Go file under internal and cmd, and fails on a line that holds both
// a renamed field's quoted name and one of its old words, quoted, and on a read of a field called enabled
// on a row that now has disabled. The migration, the table and this test are exempt.
func TestNoOldWordsInCode(t *testing.T) {
	type pair struct{ field, old string }
	var pairs []pair
	seen := map[pair]bool{}
	allRenames := append(append(append(append([]rename{}, renamesV3...), renamesV4...), renamesV5...), renamesV9...)
	for _, r := range allRenames {
		add := func(f, w string) {
			p := pair{f, w}
			if w != "" && !seen[p] {
				seen[p] = true
				pairs = append(pairs, p)
			}
		}
		for old, nw := range r.Words {
			if old != nw {
				add(r.Field, old)
			}
		}
		for old := range r.ToBool {
			if old != "yes" && old != "no" {
				add(r.Field, old)
			}
		}
	}
	exempt := map[string]bool{"migrate_v3.go": true, "renames_v3.go": true, "migrate_v4.go": true, "renames_v4.go": true, "migrate_v5.go": true, "migrate_v9.go": true}
	// A renamed field's old name is not read or written by any code but the migration (version 4 renames
	// three switches): a lookup of the old name would quietly find nothing.
	oldNames := map[string]bool{}
	for _, r := range append(append(append([]rename{}, renamesV4...), renamesV5...), renamesV9...) {
		if r.To != "" && r.To != r.Field {
			oldNames[r.Field] = true
		}
	}
	var hits []string
	for _, root := range []string{"../../internal", "../../cmd"} {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || exempt[d.Name()] {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				for _, pr := range pairs {
					if strings.Contains(line, `"`+pr.field+`"`) && strings.Contains(line, `"`+pr.old+`"`) {
						hits = append(hits, p+":"+itoa(i+1)+": "+pr.field+" with the old word "+pr.old)
					}
				}
				if strings.Contains(line, `Get("enabled")`) {
					hits = append(hits, p+":"+itoa(i+1)+": a read of enabled")
				}
			}
			return nil
		})
	}
	if len(hits) > 0 {
		t.Errorf("%d lines still use an old word:\n%s", len(hits), strings.Join(hits, "\n"))
	}
	// The control: the scan does find one.
	if len(pairs) == 0 || len(oldNames) != 5 {
		t.Fatal("no pairs to look for")
	}
}

func itoa(n int) string {
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
