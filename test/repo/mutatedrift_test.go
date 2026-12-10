package repotest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// MUTATE-DRIFT-1: a break check whose text has moved breaks nothing and cannot say whether its test
// can fail. `MUTATE_CHECK=1 perl test/lab/mutate.pl` reads every break check's text from the source and
// runs nothing; this fails the build when any is gone.

var mutateSummary = regexp.MustCompile(`(?m)^(\d+) mutations, (\d+) missing$`)

// driftedBreakChecks reads the checker's summary: how many checks there are and how many are missing.
func driftedBreakChecks(out string) (total, missing int, err error) {
	m := mutateSummary.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, fmt.Errorf("no summary line in the checker's output: %q", out)
	}
	total, _ = strconv.Atoi(m[1])
	missing, _ = strconv.Atoi(m[2])
	return total, missing, nil
}

func TestBreakChecksStillFindTheirCode(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("perl is not installed here; the check runs where it is")
	}
	cmd := exec.Command(perl, "test/lab/mutate.pl")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "MUTATE_CHECK=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the checker failed: %v\n%s", err, out)
	}
	total, missing, err := driftedBreakChecks(string(out))
	if err != nil {
		t.Fatal(err)
	}
	if total < 2000 {
		t.Fatalf("the checker found %d break checks, so it is looking in the wrong place", total)
	}
	if missing != 0 {
		t.Errorf("%d break checks no longer find their code:\n%s", missing, out)
	}
}

func TestBreakCheckDriftCheckCanFail(t *testing.T) {
	total, missing, err := driftedBreakChecks("NOT THERE      [x] a check\n2499 mutations, 1 missing\n")
	if err != nil || total != 2499 || missing != 1 {
		t.Fatalf("a drifted run read as %d, %d, %v", total, missing, err)
	}
	if _, _, err := driftedBreakChecks("something else\n"); err == nil {
		t.Error("output with no summary was accepted")
	}
}

// A break check that names no test function is dead, as one that names no code is. The checker
// reads the tree's test functions; here it runs on a small repository of its own, with a control entry
// that names a function that is there.
func TestBreakCheckNamesATestThatExists(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("perl is not installed here; the check runs where it is")
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed here")
	}
	script, err := os.ReadFile(filepath.Join(root, "test/lab/mutate.pl"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("test/lab/mutate.pl", string(script))
	write("code.go", "package x\n\nvar a = 1\n")
	write("code_test.go", "package x\n\nimport \"testing\"\n\nfunc TestReal(t *testing.T) {}\n")
	entry := func(test string) string {
		return "[ { name => 'e', file => 'code.go', from => 'var a', to => 'var b', test => '" + test + "' } ];\n"
	}
	run := func(test string) (string, error) {
		write("test/lab/mutations/zz.pl", entry(test))
		for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
			c := exec.Command(git, args...)
			c.Dir = dir
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		cmd := exec.Command(perl, "test/lab/mutate.pl")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "MUTATE_CHECK=1", "MUTATIONS=zz")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("^TestReal$|TestGone"); err != nil {
		t.Errorf("control: an entry with one test that exists was refused: %v\n%s", err, out)
	}
	if out, err := run("TestGone|^TestAlsoGone$/sub"); err == nil {
		t.Errorf("an entry whose tests are all missing was accepted:\n%s", out)
	}
}
