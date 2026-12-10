package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every OS test that runs an update states a floor for the checks it reaches, and the harness makes a
// test that cannot run say SKIPPED, not "all passed". One test over the whole set:
// a new update test without a floor, or a test that prints its own passing verdict outside the
// library's `results`, fails here.
func TestEveryUpdateOSTestStatesACheckFloor(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, "test", "os", "tests", "*.sh"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no OS tests found: %v", err)
	}
	// The update tests: those that install a release, activate a version or run update-pair.
	ran := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		name := filepath.Base(f)
		if !strings.Contains(name, "update") {
			continue
		}
		if strings.Contains(name, "optional") {
			continue
		}
		ran++
		if !regexp.MustCompile(`(?m)^\s*need_checks\s+[0-9]+`).MatchString(text) {
			t.Errorf("%s is an update test and states no need_checks floor", name)
		}
		if strings.Contains(text, "RESULT: all passed") {
			t.Errorf("%s prints its own passing verdict: use results, or skipped when it cannot run", name)
		}
	}
	if ran < 15 {
		t.Errorf("only %d update tests were found: the rule's pattern no longer matches the tests", ran)
	}
	// The library's side: results has a floor of its own, and the verdict knows SKIPPED.
	lib, _ := os.ReadFile(filepath.Join(root, "test", "os", "lib.sh"))
	if !strings.Contains(string(lib), `[ "$_floor" -ge 1 ] || _floor=1`) || !strings.Contains(string(lib), "RESULT: SKIPPED") {
		t.Error("test/os/lib.sh lost the default floor or skipped")
	}
	verdict, _ := os.ReadFile(filepath.Join(root, "test", "os", "verdict.sh"))
	if !strings.Contains(string(verdict), "RESULT: SKIPPED") || !strings.Contains(string(verdict), "ALLOW_SKIPS") {
		t.Error("test/os/verdict.sh does not count a skipped test apart")
	}
}
