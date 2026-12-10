package all_test

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// viewRowActions are the actions of views and singletons that act on one row of the view (a session, a
// neighbour, a lease, a boot environment): their handlers read the row, so they declare Scope row and the
// CLI asks which. Every other action of a view or singleton takes no row, and declaring it row makes the
// CLI refuse it with "needs a row" (P7C-1: connection-log stats was).
var viewRowActions = map[string][]string{
	"/ip/dhcp-server/active":          {"make-static", "remove"},
	"/ipv6/dhcp-server/active":        {"make-static", "remove"},
	"/routing/bgp/session":            {"reset", "refresh-in", "resend-out", "reload-filters", "clear-limit", "stop"},
	"/routing/ospf/neighbor":          {"show-lsdb"},
	"/system/update/boot-environment": {"activate", "remove", "pin", "unpin", "note"},
	"/system/user/session":            {"kill"},
}

// A view's or a singleton's action that declares Scope row must be one whose handler takes a row, listed
// above; an action on the whole view declared as row is refused by the CLI without a row. The control: each
// listed action is declared row, so the list is not stale and the loop saw them.
func TestViewActionsDeclareTheirScope(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		if o.Kind != schema.Singleton && !o.View {
			continue
		}
		for _, a := range o.Actions {
			if a.Scope != schema.ScopeRow {
				continue
			}
			seen++
			if !slices.Contains(viewRowActions[p], a.Name) {
				t.Errorf("%s %s is declared to need a row, but a view or singleton action takes none unless it is listed in viewRowActions", p, a.Name)
			}
		}
	}
	for p, names := range viewRowActions {
		o := reg.Object(p)
		if o == nil {
			t.Errorf("%s is listed but has no object", p)
			continue
		}
		for _, n := range names {
			i := slices.IndexFunc(o.Actions, func(a schema.Action) bool { return a.Name == n })
			if i < 0 || o.Actions[i].Scope != schema.ScopeRow {
				t.Errorf("%s %s is listed as a row action but is not declared one", p, n)
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d row actions on views were seen", seen)
	}
}

// The actions that must run with no row: connection and connection log commands act on the table.
func TestConnectionActionsTakeNoRow(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/firewall/connection", "/firewall/connection-log"} {
		o := reg.Object(p)
		if o == nil || len(o.Actions) == 0 {
			t.Fatalf("%s has no actions", p)
		}
		for _, a := range o.Actions {
			if a.Scope != schema.ScopeObject {
				t.Errorf("%s %s: scope %q, want object", p, a.Name, a.Scope)
			}
		}
	}
}
