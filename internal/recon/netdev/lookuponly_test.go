package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-779: a lookup-only rule is followed, at the next preference, by a blackhole rule with its own
// selectors, on each family, so an IPv6 lookup for a socket bound to an interface, which passes over
// the table's terminal, ends there and not in main. A plain lookup rule gets none (the control). A
// band whose numbers left no room after a lookup-only rule is spaced again.
func TestLookupOnlyEndsWithItsOwnBlackhole(t *testing.T) {
	const tbl, only, plain, after = "01J0000000000000000000000T", "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/routing/table", row(t, o["/routing/table"], tbl, map[string]any{"name": "kill", "table-id": 100}))
		for i, r := range []struct {
			id     string
			fields map[string]any
		}{
			{only, map[string]any{"uid-range": "3000-3000", "action": "lookup-only-in-table", "table": tbl}},
			{after, map[string]any{"uid-range": "3000-3000", "table": "main"}},
			{plain, map[string]any{"src-address": "192.0.2.0/24", "table": tbl}},
		} {
			x := row(t, o["/routing/rule"], r.id, r.fields)
			x.Pos = string(rune('a' + i))
			b.Put("/routing/rule", x)
		}
	})
	check := func(what string, k *Kernel) map[string]int {
		t.Helper()
		d, err := (&Rules{k: k}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		rd := d.(*RulesDesired)
		p := rd.Prefs[only]
		fams := map[int]bool{}
		for _, r := range rd.Rules {
			switch {
			case r.Owner == only:
				if r.Pref != p || r.Action != frToTable || r.Table != 100 || r.UID != "3000-3000" {
					t.Errorf("%s: the lookup: %+v", what, r)
				}
			case r.Owner == only+" bound":
				fams[r.Family] = true
				if r.Pref != p+1 || r.Action != frBlackhole || r.Table != 0 || r.UID != "3000-3000" || !r.Generated {
					t.Errorf("%s: the blackhole after it: %+v, wanted at %d with uidrange 3000-3000", what, r, p+1)
				}
			case r.Action == frBlackhole:
				t.Errorf("%s: a blackhole rule for a rule that isn't lookup-only: %+v", what, r)
			}
		}
		if !fams[4] || !fams[6] {
			t.Errorf("%s: the blackhole after the lookup-only rule, by family: %v, wanted both", what, fams)
		}
		if q := rd.Prefs[after]; q <= p+1 {
			t.Errorf("%s: the next rule is at %d, the lookup-only rule at %d, with no room for its blackhole", what, q, p)
		}
		return rd.Prefs
	}
	k := &Kernel{}
	k.init()
	prefs := check("from nothing", k)
	// Numbers on record that left the next rule right after the lookup-only one: spaced again.
	k.st.RulePrefs = map[string]int{only: prefs[only], after: prefs[only] + 1, plain: prefs[only] + 2}
	check("closed up", k)
}
