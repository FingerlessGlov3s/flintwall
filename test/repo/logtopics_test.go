package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/logd"
)

// The log topics a rule may name are listed twice, in the core's Go code and in flintwall-logd, the Rust
// program that checks the rules and ships. A topic in one list only passes every unit test and is refused
// by the real logd at the first commit that names it: the lab found this for "alarm", which no test
// had committed. The two lists must be the same.
func TestLogTopicsAreTheSameInGoAndRust(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "rust/logd/src/entry.rs"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)pub const TOPICS: \[&str; (\d+)\] = \[(.*?)\];`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no TOPICS list in entry.rs")
	}
	var rust []string
	for _, q := range regexp.MustCompile(`"([a-z0-9-]+)"`).FindAllSubmatch(m[2], -1) {
		rust = append(rust, string(q[1]))
	}
	if string(m[1]) != itoa(len(rust)) {
		t.Errorf("entry.rs says %s topics and lists %d", m[1], len(rust))
	}
	goList := append([]string(nil), logd.Topics...)
	sort.Strings(goList)
	sort.Strings(rust)
	if len(goList) != len(rust) {
		t.Fatalf("Go has %d topics %v, Rust %d %v", len(goList), goList, len(rust), rust)
	}
	for i := range goList {
		if goList[i] != rust[i] {
			t.Errorf("topic lists differ at %d: Go %q, Rust %q", i, goList[i], rust[i])
		}
	}
	if len(goList) < 20 {
		t.Error("control: far too few topics were read")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
