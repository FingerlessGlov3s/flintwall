package commit

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema/all"
)

// The firewall trace is a diagnostic like the other tools, so it needs the tools permission and not
// commit (A-3601). The expected values are written out here: a user holding tools and not commit may run
// it, a user holding commit and not tools may not, and every other action under /tool/ that runs a
// probe says tools too, so a diagnostic added later is not held to commit by default.
func TestFirewallTraceNeedsTools(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/tool/firewall-trace")
	if o == nil || len(o.Actions) != 1 || o.Actions[0].Name != "run" {
		t.Fatalf("the trace object: %+v", o)
	}
	if got := o.Actions[0].NeedsOf(); got != "tools" {
		t.Errorf("run needs %q, want tools", got)
	}
	// The control: the scan reads the declared need and not a name, so a probe that needs commit is seen.
	n := 0
	for _, p := range reg.Paths() {
		if !strings.HasPrefix(p, "/tool/") {
			continue
		}
		for _, a := range reg.Object(p).Actions {
			if a.Name == "run" {
				n++
				if a.NeedsOf() == "commit" {
					t.Errorf("%s run needs commit", p)
				}
			}
		}
	}
	if n < 8 {
		t.Errorf("only %d tools were scanned", n)
	}
	// The built-in groups: full holds tools, read does not.
	if g, _ := auth.Builtin("full"); !g.Perms[auth.PermTools] {
		t.Error("full has no tools permission")
	}
	if g, _ := auth.Builtin("read"); g.Perms[auth.PermTools] {
		t.Error("read has the tools permission")
	}
}
