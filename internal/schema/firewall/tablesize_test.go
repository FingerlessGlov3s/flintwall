package firewall_test

import (
	"fmt"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A rule from or to any is written once for each pair, so a table can be handed to nft that
// takes minutes and gigabytes: the lint warns past a size and refuses past a larger one. The
// controls: the same rules each for one pair are under both, and a table just under the warning is
// silent. The sizes are lowered so the table is small; the estimate is the same.
func TestATableOfAnyRulesIsWarnedAndBounded(t *testing.T) {
	warn, max := fw.TableLinesWarn, fw.TableLinesMax
	t.Cleanup(func() { fw.TableLinesWarn, fw.TableLinesMax = warn, max })
	fw.TableLinesWarn, fw.TableLinesMax = 300, 1500

	zones := func(n int) []cfgRow {
		var z []cfgRow
		for i := 0; i < n; i++ {
			z = append(z, zone(fmt.Sprintf("Z%d", i), fmt.Sprintf("e%d", i)))
		}
		return z
	}
	rules := func(n int, from, to string) []cfgRow {
		var r []cfgRow
		for i := 0; i < n; i++ {
			r = append(r, row(fw.RulePath, m{"name": fmt.Sprintf("r%d", i), "from": zoneWord(from), "to": zoneWord(to), "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-address": []string{fmt.Sprintf("192.0.2.%d", i%250+1)}}))
		}
		return r
	}
	count := func(rows []cfgRow) (w, e bool) {
		p := problems(t, rows, nil, "")
		return has(p, "W-FW-72"), has(p, "E-FW-62")
	}
	// 8 zones: 64 pairs for any to any, at 3 lines each.
	if w, e := count(append(zones(8), rules(1, "any", "any")...)); w || e { // 192 lines: under both
		t.Errorf("one rule on 8 zones: warned %v refused %v", w, e)
	}
	if w, e := count(append(zones(8), rules(2, "any", "any")...)); !w || e { // 384 lines
		t.Errorf("two rules on 8 zones: warned %v refused %v, want a warning only", w, e)
	}
	if w, e := count(append(zones(8), rules(9, "any", "any")...)); e == false || w {
		t.Errorf("nine rules on 8 zones: warned %v refused %v, want a refusal only (1,728 lines)", w, e)
	}
	// The control: many rules, each for one pair, are small however many there are.
	if w, e := count(append(zones(8), rules(100, "Z0", "Z1")...)); w || e {
		t.Errorf("100 rules for one pair: warned %v refused %v, want neither", w, e)
	}
}
