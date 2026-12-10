package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// AUDIT-STRUCT-1 and AUDIT-STRUCT-2: the decisions file is the one place a decision lives, so every
// decision that code or a spec cites has a row in it, and every row is inside a table (a renderer shows
// a row with no header above it as text).

var (
	decisionRow  = regexp.MustCompile(`^\| A-(\d+) `)
	decisionCite = regexp.MustCompile(`\bA-(\d+)\b`)
	// "A-1488 to A-1496" cites a range; its end is not a decision on its own, and nor is a placeholder.
	rangeEnd = regexp.MustCompile(`\bto A-(\d+)\b`)
)

// decisionIDs returns the numbers of the A- rows in the decisions file's text.
func decisionIDs(doc string) map[int]bool {
	out := map[int]bool{}
	for _, l := range strings.Split(doc, "\n") {
		if m := decisionRow.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[1])
			out[n] = true
		}
	}
	return out
}

// citedDecisions returns the A- numbers cited in s that are not the end of a range.
func citedDecisions(s string) []int {
	var out []int
	for _, m := range decisionCite.FindAllStringSubmatchIndex(s, -1) {
		// the range end begins 3 bytes ("to ") before the digits' "A-"
		if m[0] >= 3 && s[m[0]-3:m[0]] == "to " {
			continue
		}
		n, _ := strconv.Atoi(s[m[2]:m[3]])
		out = append(out, n)
	}
	return out
}

// rowsOutsideTables lists the A- rows whose previous line is not part of a table.
func rowsOutsideTables(doc string) []string {
	var out []string
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if decisionRow.MatchString(l) && (i == 0 || !strings.HasPrefix(lines[i-1], "|")) {
			out = append(out, l[:min(len(l), 40)])
		}
	}
	return out
}

func TestDecisionRowsAreInsideTables(t *testing.T) {
	if bad := rowsOutsideTables(readFile(t, "docs/spec/14-decisions.md")); len(bad) > 0 {
		t.Fatalf("decision rows with no table above them: %q", bad)
	}
}

func TestDecisionRowsCheckCanFail(t *testing.T) {
	good := "| Id | D |\n|---|---|\n| A-1 | x |\n| A-2 | y |\n"
	if bad := rowsOutsideTables(good); len(bad) != 0 {
		t.Fatalf("a table was flagged: %q", bad)
	}
	bad := "- a bullet\n| A-1 | x |\n"
	if got := rowsOutsideTables(bad); len(got) != 1 {
		t.Fatalf("a row after a bullet was not flagged: %q", got)
	}
}

func TestEveryCitedDecisionHasARow(t *testing.T) {
	rows := decisionIDs(readFile(t, "docs/spec/14-decisions.md"))
	if len(rows) < 500 {
		t.Fatalf("found %d decision rows, so the scan is looking in the wrong place", len(rows))
	}
	missing := map[int][]string{}
	for _, dir := range []string{"internal", "cmd", "addons", "image", "test", "docs/spec", "rust", "site"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				base := d.Name()
				if localBuildTree(p) || base == "repo" && filepath.Base(filepath.Dir(p)) == "test" || base == "vendor" || base == "target" || base == "public" || base == "resources" || base == ".build" {
					return filepath.SkipDir
				}
				return nil
			}
			switch filepath.Ext(p) {
			case ".go", ".md", ".sh", ".pl", ".rs", ".toml", ".txt", ".yml", ".yaml":
			default:
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for _, n := range citedDecisions(string(b)) {
				if !rows[n] {
					rel, _ := filepath.Rel(root, p)
					missing[n] = append(missing[n], filepath.ToSlash(rel))
				}
			}
			return nil
		})
	}
	var ids []int
	for n := range missing {
		ids = append(ids, n)
	}
	sort.Ints(ids)
	for _, n := range ids {
		t.Errorf("A-%d is cited (%s) and has no row in 14-decisions.md", n, missing[n][0])
	}
}

func TestCitedDecisionCheckCanFail(t *testing.T) {
	rows := decisionIDs("| A-12 | x |\n| A-07 | y |\n")
	if !rows[12] || !rows[7] {
		t.Fatalf("rows not read: %v", rows)
	}
	got := citedDecisions("see A-12, A-7 and A-9, A-1488 to A-1496")
	want := []int{12, 7, 9, 1488}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

// The ids of a table rise from row to row, and none is used twice. A branch that merges its rows
// below another's, or twice, is found here, not by a reader looking for A-2912.
func decisionOrderProblems(doc string) []string {
	var out []string
	seen := map[int]bool{}
	last := 0
	for _, l := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(l, "|") {
			last = 0
			continue
		}
		m := decisionRow.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		if seen[n] {
			out = append(out, "A-"+m[1]+" is used twice")
		} else if n < last {
			out = append(out, "A-"+m[1]+" follows A-"+strconv.Itoa(last))
		}
		seen[n] = true
		last = n
	}
	return out
}

func TestDecisionIDsRiseAndAreNotReused(t *testing.T) {
	if bad := decisionOrderProblems(readFile(t, "docs/spec/14-decisions.md")); len(bad) > 0 {
		t.Errorf("decision rows out of order or repeated: %q", bad)
	}
}

func TestDecisionOrderCheckCanFail(t *testing.T) {
	head := "| Id | D |\n|---|---|\n"
	if got := decisionOrderProblems(head + "| A-1 | x |\n| A-2 | y |\n| A-5 | z |\n"); len(got) != 0 {
		t.Errorf("a table in order was flagged: %q", got)
	}
	if got := decisionOrderProblems(head + "| A-4 | x |\n| A-2 | y |\n"); len(got) != 1 {
		t.Errorf("a row below a later one was not flagged: %q", got)
	}
	if got := decisionOrderProblems(head + "| A-4 | x |\n| A-4 | x |\n"); len(got) != 1 {
		t.Errorf("a row twice was not flagged: %q", got)
	}
}
