package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Checks on the documents that describe the project, so a statement that has gone stale fails a test
// and is not found by a reader (R13-B5, R13-B6, R13-B7).

var (
	testID   = regexp.MustCompile(`T-[A-Z0-9]+-[0-9]+[a-z]?`)
	tableRow = regexp.MustCompile(`^\| (T-[A-Z0-9]+-[0-9]+[a-z]?) \|`)
)

func readFile(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// testRows are the rows of 12-testing.md, by test id, with the line number each is on.
func testRows(doc string) (rows map[string]string, dup []string, orphan []string) {
	rows = map[string]string{}
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		m := tableRow.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if _, ok := rows[m[1]]; ok {
			dup = append(dup, m[1])
		}
		rows[m[1]] = l
		// A row after a blank line is outside its table, and renders as text (T-CONNLOG-5).
		if i > 0 && strings.TrimSpace(lines[i-1]) == "" {
			orphan = append(orphan, m[1])
		}
	}
	return
}

func TestTestIDsAreUniqueAndInTables(t *testing.T) {
	_, dup, orphan := testRows(readFile(t, "docs/spec/12-testing.md"))
	if len(dup) > 0 {
		t.Errorf("12-testing.md defines these test ids twice, so a citation is ambiguous: %v", dup)
	}
	if len(orphan) > 0 {
		t.Errorf("12-testing.md has these rows after a blank line, outside their table: %v", orphan)
	}
}

func TestTestIDCheckCanFail(t *testing.T) {
	doc := "| Id | Test |\n|---|---|\n| T-A-1 | one |\n| T-A-2 | two |\n\n| T-A-3 | three |\n| T-A-2 | again |\n"
	rows, dup, orphan := testRows(doc)
	if len(rows) != 3 || len(dup) != 1 || dup[0] != "T-A-2" || len(orphan) != 1 || orphan[0] != "T-A-3" {
		t.Errorf("rows %d, dup %v, orphan %v", len(rows), dup, orphan)
	}
	// Positive control: a clean table reports nothing.
	_, dup, orphan = testRows("| Id | Test |\n|---|---|\n| T-A-1 | one |\n| T-A-2 | two |\n")
	if len(dup)+len(orphan) != 0 {
		t.Errorf("a clean table: %v %v", dup, orphan)
	}
}

// citedIDs reads every test id named in the code, scripts and READMEs that run or describe tests.
func citedIDs(t testing.TB) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, dir := range []string{"test", "internal", "cmd", "addons", "sdk", "rust", "image", "ui/e2e", "ui/src"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if n := d.Name(); n == "target" || n == "node_modules" || n == ".git" || localBuildTree(p) {
					return filepath.SkipDir
				}
				return nil
			}
			if filepath.Base(p) == "docs_test.go" {
				return nil // this file lists ids; naming one here is not a test of it
			}
			switch filepath.Ext(p) {
			case ".go", ".sh", ".pl", ".py", ".rs", ".md", ".mjs", ".ts", ".tsx":
			default:
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for _, id := range testID.FindAllString(string(b), -1) {
				out[id] = true
			}
			return nil
		})
	}
	return out
}

// notBuilt is the marker a row carries while no test exists for it (R13-B7).
const notBuilt = "Not built yet"

// uncitedRows are the rows no test, script or test README names, which don't say so.
func uncitedRows(rows map[string]string, cited map[string]bool) []string {
	var out []string
	for id, row := range rows {
		if !cited[id] && !strings.Contains(row, notBuilt) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// notLabelled are rows that no code, script or test README names by id, and that don't say they are not
// built. Some are built under another label (the M9 round numbers its own steps, the BGP, trigger and
// CLI tests are named by what they do), and some may not be; R13-B7 asked for the unbuilt ones to say
// so, and these are the ones not yet sorted. An entry goes when its row is named by a test or marked,
// and a new row can't join: it is cited, marked, or listed here on purpose.
var notLabelled = strings.Fields(`T-ADDON-1 T-ADDON-2 T-ADDON-3 T-ADDON-5 T-ADDON-6 T-BGP-2 T-BGP-3 T-BGP-4 T-CLI-10 T-CLI-8
	T-DHCP-1 T-HA-2 T-HELPER-3 T-L2TP-2 T-LOG-1 T-LOG-2 T-NAT-4 T-SECRET-4 T-SHELL-1 T-TRIG-1 T-TRIG-2 T-TRIG-3
	T-TRIG-4 T-TRIG-5 T-TRIG-6 T-TRIG-7 T-UPD-5 T-UPD-6 T-UPD-7b T-VRF-1`)

// namedButNotATest are rows marked not built whose id appears in code that is not a test.
var namedButNotATest = map[string]string{"T-LLDP-1": "named in the catalogue's known gaps (internal/schema/catalog/gaps.go)"}

func TestRequiredTestsNobodyBuiltSayNotBuilt(t *testing.T) {
	rows, _, _ := testRows(readFile(t, "docs/spec/12-testing.md"))
	if len(rows) < 100 {
		t.Fatalf("read %d rows: the scan is looking at the wrong thing", len(rows))
	}
	cited := citedIDs(t)
	if len(cited) < 50 {
		t.Fatalf("found %d cited ids: the scan is looking in the wrong place", len(cited))
	}
	listed := map[string]bool{}
	for _, id := range notLabelled {
		listed[id] = true
		switch {
		case rows[id] == "":
			t.Errorf("notLabelled lists %s, which 12-testing.md has no row for", id)
		case cited[id]:
			t.Errorf("notLabelled lists %s, which a test now names: remove it", id)
		case strings.Contains(rows[id], notBuilt):
			t.Errorf("notLabelled lists %s, which is marked not built: remove it", id)
		}
	}
	var bad []string
	for _, id := range uncitedRows(rows, cited) {
		if !listed[id] {
			bad = append(bad, id)
		}
	}
	if len(bad) > 0 {
		t.Errorf("no test, script or test README names these, and the row doesn't say %q: %v", notBuilt, bad)
	}
	// A row that says it isn't built, but is cited, is stale the other way.
	for id, row := range rows {
		if _, ok := namedButNotATest[id]; !ok && cited[id] && strings.Contains(row, notBuilt) {
			t.Errorf("%s says %q and a test names it", id, notBuilt)
		}
	}
}

func TestNotBuiltCheckCanFail(t *testing.T) {
	rows := map[string]string{"T-A-1": "| T-A-1 | built |", "T-A-2": "| T-A-2 | " + notBuilt + ". later |", "T-A-3": "| T-A-3 | forgotten |"}
	got := uncitedRows(rows, map[string]bool{"T-A-1": true})
	if len(got) != 1 || got[0] != "T-A-3" {
		t.Errorf("%v", got)
	}
	if got := uncitedRows(rows, map[string]bool{"T-A-1": true, "T-A-3": true}); len(got) != 0 {
		t.Errorf("positive control: %v", got)
	}
}

// R13-B5: the status lines in CLAUDE.md, README.md and the overview were written at M2 and never moved.

var progressRow = regexp.MustCompile(`(?m)^\| (M\d+) \| (Done|Built|Mostly built)`)

// builtMilestones are the milestones the roadmap's Progress table says are done, built or mostly built.
func builtMilestones(roadmap string) []string {
	var out []string
	for _, m := range progressRow.FindAllStringSubmatch(roadmap, -1) {
		out = append(out, m[1])
	}
	return out
}

// staleStatus lists the milestones a status text leaves out, and the phrases it uses that Progress
// has outgrown.
func staleStatus(text string, built []string) []string {
	var out []string
	for _, m := range built {
		if !regexp.MustCompile(`\b` + m + `\b`).MatchString(text) {
			out = append(out, "doesn't mention "+m+", which Progress says is built")
		}
	}
	for _, p := range []string{"no firewall in it yet", "core engine (M2) built", "core engine (milestone M2)"} {
		if strings.Contains(text, p) {
			out = append(out, "still says \""+p+"\"")
		}
	}
	return out
}

func TestStatusLinesMatchProgress(t *testing.T) {
	built := builtMilestones(readFile(t, "docs/spec/13-roadmap.md"))
	if len(built) < 8 {
		t.Fatalf("read %d built milestones from Progress", len(built))
	}
	// CLAUDE.md lists the milestones that are built by number.
	if problems := staleStatus(strings.SplitN(readFile(t, "CLAUDE.md"), "\n", 6)[2], built); len(problems) > 0 {
		t.Errorf("CLAUDE.md's status line: %v", problems)
	}
	// The README and the overview say it in words, so only the stale phrases are checked.
	for _, f := range []string{"README.md", "docs/spec/00-overview.md"} {
		for _, p := range staleStatus(readFile(t, f), nil) {
			t.Errorf("%s %s", f, p)
		}
	}
}

func TestStatusCheckCanFail(t *testing.T) {
	built := []string{"M1", "M2", "M9"}
	if got := staleStatus("The image (M1), core engine (M2) and addons (M9) are built.", built); len(got) != 0 {
		t.Errorf("positive control: %v", got)
	}
	if got := staleStatus("The image (M1) and core engine (M2) are built.", built); len(got) != 1 {
		t.Errorf("a missing milestone: %v", got)
	}
	if got := staleStatus("There's no firewall in it yet.", nil); len(got) != 1 {
		t.Errorf("a stale phrase: %v", got)
	}
}

// R13-B8: a script that gives a machine a public resolver tells the reader which service the lab
// trusts, and sends a lab's lookups there. A resolver comes from the environment or the host.
var publicResolver = regexp.MustCompile(`\b(1\.1\.1\.1|1\.0\.0\.[0-9]+|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|208\.67\.22[02]\.22[02])\b`)

// localBuildTree is the OS tests' own build tree, test/os/.build (gitignored): a copy of the source
// and the image's build output, left by a local image build. It is not the repo, so the scans skip
// it; otherwise a build on this machine makes them report its copies.
func localBuildTree(p string) bool {
	return filepath.Clean(p) == filepath.Join(root, "test", "os", ".build")
}

func scriptsWithPublicResolvers(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, dir := range []string{"test", "image", "cmd", "addons", "rust"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() && localBuildTree(p) {
				return filepath.SkipDir
			}
			if err != nil || d.IsDir() || filepath.Ext(p) != ".sh" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err == nil && publicResolver.Match(b) {
				rel, _ := filepath.Rel(root, p)
				out = append(out, filepath.ToSlash(rel))
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func TestScriptsHardCodeNoPublicResolver(t *testing.T) {
	if got := scriptsWithPublicResolvers(t); len(got) > 0 {
		t.Errorf("these scripts name a public resolver: take it from the environment or the host: %v", got)
	}
}

func TestResolverCheckCanFail(t *testing.T) {
	if !publicResolver.MatchString(`echo "nameserver 1.1.1.1"`) || !publicResolver.MatchString("--nameserver 8.8.8.8 ") {
		t.Error("a public resolver should match")
	}
	// Controls: documentation and private addresses, and a version string, are not resolvers.
	for _, ok := range []string{"nameserver 192.0.2.53", "nameserver 10.1.1.1", "version 21.1.1.12", "ip 8.8.8.80"} {
		if publicResolver.MatchString(ok) {
			t.Errorf("%q is not a public resolver", ok)
		}
	}
}
