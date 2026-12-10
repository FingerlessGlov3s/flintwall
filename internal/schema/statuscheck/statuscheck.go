// Package statuscheck is a test helper: it holds what a producer returns to the types its object
// declares, as the core does before it hands a status to a client (A-3462). A subsystem's status test
// runs its producer, then calls Check, so the test is on the path the product takes.
package statuscheck

import (
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// Check fails the test for each value of st that does not fit the type o declares for it, and for
// each key o does not declare. It returns the keys that were checked, so a test can say it saw the
// fields it meant to.
func Check(t testing.TB, o *schema.Object, st map[string]any) []string {
	t.Helper()
	types := map[string]schema.Type{}
	for _, f := range o.Status {
		types[f.Name] = f.Type
	}
	var seen []string
	for k, v := range st {
		ty, ok := types[k]
		if !ok {
			t.Errorf("%s: status key %q is not declared", o.Path, k)
			continue
		}
		// What the core sends: the value brought to its type first, then held to it (A-3548).
		nv, keep := schema.NormalizeStatusValue(ty, v)
		if !keep {
			continue
		}
		if err := schema.CheckStatusValue(ty, nv); err != nil {
			t.Errorf("%s: %s %v (%T)", o.Path, k, err, v)
		}
		seen = append(seen, k)
	}
	sort.Strings(seen)
	return seen
}
