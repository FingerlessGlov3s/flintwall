package nettest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// T-APPLY-4 says every setting is applied and read back from the kernel, and the coverage maps in this
// package let a setting off with a reason instead. A reason that is empty, a placeholder, keyed to a
// field that has since been renamed or removed, or naming a test that no longer exists, would let a
// setting go unread with nothing to show it. reasonProblems is that check.

// A reason names tests as TestSomething, in this package or in internal/.
var testName = regexp.MustCompile(`\bTest[A-Z][A-Za-z0-9_]*`)

// A reason that is only one of these says nothing.
var placeholder = regexp.MustCompile(`(?i)^\W*(todo|tbd|fixme|xxx|n/?a|none|later|placeholder|not tested|untested|skip(ped)?|wip|\?+|\.+|-+)\W*$`)

// minReasonWords is the shortest a reason with no test named can be and still say why ("control plane
// only" is the least the existing ones say). A reason that names a test that exists needs no more.
const minReasonWords = 3

// repoTests lists every Go test function in the repository's own code (not vendor), by name. It returns
// nil when there is no source tree, as on a lab VM, where this package's binary runs alone: the
// citations are then not checked here. They are checked from the source by test/repo (TestCitedTestsExist).
func repoTests(t testing.TB) map[string]bool {
	t.Helper()
	if _, err := os.Stat("../../internal"); err != nil {
		t.Log("no source tree beside this binary, so cited test names are checked by test/repo instead")
		return nil
	}
	out := map[string]bool{}
	def := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]*)\(`)
	for _, dir := range []string{"../../test", "../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range def.FindAllSubmatch(b, -1) {
				out[string(m[1])] = true
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if len(out) < 100 {
		t.Fatalf("found %d tests in the repository, so the scan is looking in the wrong place", len(out))
	}
	return out
}

// reasonProblems checks one coverage map. keyed says its keys are "path field"; a map keyed by field
// name alone is checked against every object whose path starts with prefix.
func reasonProblems(name string, m map[string]string, reg *schema.Registry, tests map[string]bool, prefix string) []string {
	uniform := map[string]bool{}
	for _, u := range schema.UniformFields() {
		uniform[u.Name] = true
	}
	var out []string
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		why := m[k]
		if i := strings.LastIndex(k, " "); prefix == "" {
			if i < 0 {
				out = append(out, fmt.Sprintf("%s: key %q isn't \"path field\"", name, k))
			} else if o := reg.Object(k[:i]); o == nil {
				out = append(out, fmt.Sprintf("%s: %q names an object the schema doesn't have", name, k))
			} else if o.Field(k[i+1:]) == nil && !uniform[k[i+1:]] {
				out = append(out, fmt.Sprintf("%s: %q names a field %s doesn't have", name, k, k[:i]))
			}
		} else if !fieldUnder(reg, prefix, k) {
			out = append(out, fmt.Sprintf("%s: %q names a field no object under %s has", name, k, prefix))
		}
		switch {
		case strings.TrimSpace(why) == "":
			out = append(out, fmt.Sprintf("%s: %q has an empty reason", name, k))
		case placeholder.MatchString(why):
			out = append(out, fmt.Sprintf("%s: %q has a placeholder reason %q", name, k, why))
		case len(strings.Fields(why)) < minReasonWords && !testName.MatchString(why):
			out = append(out, fmt.Sprintf("%s: %q has a reason of under %d words, %q", name, k, minReasonWords, why))
		}
		for _, tn := range testName.FindAllString(why, -1) {
			if tests != nil && !tests[tn] {
				out = append(out, fmt.Sprintf("%s: %q cites %s, which no test file defines", name, k, tn))
			}
		}
	}
	return out
}

func fieldUnder(reg *schema.Registry, prefix, field string) bool {
	for _, p := range reg.Paths() {
		if strings.HasPrefix(p, prefix) && reg.Object(p).Field(field) != nil {
			return true
		}
	}
	return false
}

// The check has to be able to fail: each of these is a way a reason goes wrong, and the first is the
// control, a good map that passes.
func TestReasonCheckCanFail(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{"TestRealOne": true}
	const path, field = "/system/identity", "name"
	if reg.Object(path) == nil || reg.Object(path).Field(field) == nil {
		t.Fatalf("%s %s is the fixture's real field, and it's gone", path, field)
	}
	good := path + " " + field
	for _, c := range []struct {
		name, key, why, want string
	}{
		{"positive control", good, "read back by TestRealOne from the running daemon", ""},
		{"empty", good, "", "empty reason"},
		{"blank", good, "   ", "empty reason"},
		{"TODO", good, "TODO", "placeholder"},
		{"n/a", good, "n/a", "placeholder"},
		{"tbd with punctuation", good, " - tbd. ", "placeholder"},
		{"one word", good, "later", "placeholder"},
		{"too short to say why", good, "no kernel", "under 3 words"},
		{"a short reason that names an existing test", good, "TestRealOne", ""},
		{"a test that's gone", good, "read back by TestRenamedAway from the daemon", "cites TestRenamedAway"},
		{"a field that's gone", path + " renamed-field", "read back by TestRealOne from the daemon", "doesn't have"},
		{"an object that's gone", "/system/gone name", "read back by TestRealOne from the daemon", "names an object"},
		{"no field in the key", "/system/identity", "read back by TestRealOne from the daemon", "isn't \"path field\""},
	} {
		got := strings.Join(reasonProblems("fixture", map[string]string{c.key: c.why}, reg, tests, ""), "\n")
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// A map keyed by field name alone (the DNS one) is checked against the objects under its prefix.
	if p := reasonProblems("dns", map[string]string{"nonesuch": "read back by TestRealOne from unbound"}, reg, tests, "/ip/dns"); len(p) != 1 {
		t.Errorf("a bare name no /ip/dns object has passed: %v", p)
	}
}

// The maps the schema-only tests can't see: they iterate the schema and look each field up, so a
// reason keyed to a renamed or removed field was never visited. This visits the keys.
func TestPlatformIndependentReasonsAreHonest(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	tests := repoTests(t)
	maps := map[string]map[string]string{"systemNotRead": systemNotRead, "m7Elsewhere": m7Elsewhere(), "certElsewhere": certElsewhere()}
	n := 0
	for name, m := range maps {
		n += len(m)
		for _, p := range reasonProblems(name, m, reg, tests, "") {
			t.Error(p)
		}
	}
	if n < 300 {
		t.Errorf("only %d reasons were checked, so this isn't checking what it says", n)
	}
}
