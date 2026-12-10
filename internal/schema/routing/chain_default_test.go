package routing_test

import (
	"fmt"
	"testing"
)

// E-FILTER-DEFAULT reads each chain's default actions from an index built once per config
// A row with a default-action has it when another row of its chain gives a different
// one. The expected rows come from comparing every pair. Controls: a chain whose rows agree, a row
// with no default-action in a disagreeing chain, and the same actions split over two chains.
func TestChainDefaultsMatchPairwise(t *testing.T) {
	type f struct{ chain, da string }
	rows := []f{{"a", "accept"}, {"a", "reject"}, {"a", ""}, {"a", "accept"}, {"b", "accept"}, {"b", "accept"}, {"c", "reject"}, {"d", "accept"}}
	var cfg []cfgRow
	for _, x := range rows {
		fields := m("chain", x.chain, "match-prefix", []any{"2001:db8::/32+"})
		if x.da != "" {
			fields["default-action"] = x.da
		}
		cfg = append(cfg, r(filt, fields))
	}
	want := map[string]bool{}
	for i, x := range rows {
		for j, o := range rows {
			if i != j && x.chain == o.chain && x.da != "" && o.da != "" && x.da != o.da {
				want[fmt.Sprintf("01J00000000000000000000%03d", i)] = true
			}
		}
	}
	if len(want) != 3 {
		t.Fatalf("the expectation has %d rows, want chain a's three with a default", len(want))
	}
	got := map[string]bool{}
	for _, p := range problems(t, cfg...) {
		if p.Code == "E-FILTER-DEFAULT" {
			if got[p.ID] {
				t.Errorf("row %s has E-FILTER-DEFAULT twice", p.ID)
			}
			got[p.ID] = true
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rows with E-FILTER-DEFAULT %v, want %v", got, want)
	}
}
