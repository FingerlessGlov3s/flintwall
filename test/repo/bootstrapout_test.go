package repotest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// Until the core's table loads, and for good if it never does, the helper users reach nothing,
// as in the core's table (A-3043, A-3055). The bootstrap table has an output chain that drops what each
// of them sends. The controls: the chain accepts the rest (root's output, the box's own ssh replies),
// and every uid the core's table holds is there, so the two lists cannot drift.
func TestBootstrapTableContainsTheHelperUsers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "image/overlay/etc/flintwall/bootstrap.nft.in"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "chain output"):
			in = true
		case in && l == "}":
			in = false
		case in && l != "" && !strings.HasPrefix(l, "#"):
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		t.Fatal("the bootstrap table has no output chain")
	}
	if !strings.Contains(strings.Join(out, "\n"), "policy accept") {
		t.Errorf("the output chain does not accept what is not a helper's: %v", out)
	}
	for _, h := range nft.HelperUsers {
		want := fmt.Sprintf("meta skuid %d drop", h.UID)
		found := false
		for _, l := range out {
			found = found || l == want
		}
		if !found {
			t.Errorf("the output chain does not drop %s (uid %d): %v", h.Name, h.UID, out)
		}
	}
	for _, l := range out {
		if strings.Contains(l, "skuid 0 ") {
			t.Errorf("a rule on root's output: %s", l)
		}
	}
}
