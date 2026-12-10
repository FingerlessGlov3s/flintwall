package firewall_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// aliasConfig is n network aliases of one entry each, half of them named by a rule if rules is
// set, and a nested alias over every tenth (at most 200), on the real registry's types; without
// rules, one rule uses an empty host alias. Ids are made here, as build's run out at a thousand
// rows.
func aliasConfig(t testing.TB, n int, rules bool) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id, pos string, fields map[string]any) {
		o := reg.Object(path)
		r := schema.NewRow(id, pos)
		for name, v := range fields {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := o.Field(name).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, name, v, err)
			}
			r = r.With(name, val)
		}
		b.Put(path, r)
	}
	id := func(kind byte, i int) string { return fmt.Sprintf("01J%c%022d", kind, i) }
	put(fw.ZonePath, id('Z', 1), "", map[string]any{"name": "LAN", "interfaces": []string{"lan0"}})
	put(fw.ZonePath, id('Z', 2), "", map[string]any{"name": "WAN", "interfaces": []string{"wan0"}})
	var nested []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("a%d", i)
		entry := fmt.Sprintf("198.51.%d.%d/32", i/250, i%250)
		if i%2 == 1 {
			entry = fmt.Sprintf("2001:db8:%x::/48", i)
		}
		put(fw.AliasPath, id('A', i), "", map[string]any{"name": name, "type": "network", "entries": []string{entry}})
		if rules && i%2 == 0 {
			put(fw.RulePath, id('R', i), fmt.Sprintf("r%06d", i), map[string]any{"from": id('Z', 1), "to": id('Z', 2), "src-alias": name, "action": "drop"})
		}
		if i%10 == 0 && len(nested) < 200 {
			nested = append(nested, name)
		}
	}
	put(fw.AliasPath, id('N', 1), "", map[string]any{"name": "tenth", "type": "nested", "members": nested})
	if !rules {
		put(fw.AliasPath, id('N', 2), "", map[string]any{"name": "hole", "type": "host"})
		put(fw.RulePath, id('R', 1), "r1", map[string]any{"from": id('Z', 1), "to": id('Z', 2), "src-alias": "hole", "action": "accept"})
	}
	return b.Done()
}

// Measurement, run by hand: FW_MEASURE=1 go test -run TestMeasureAliasLint.
func TestMeasureAliasLint(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("measurement, set FW_MEASURE=1")
	}
	for _, rules := range []bool{false, true} {
		for _, n := range []int{1000, 2000, 4000} {
			cfg := aliasConfig(t, n, rules)
			t0 := time.Now()
			ps := fw.Check(cfg, cfg, "", nil)
			t.Logf("%d aliases, rules %v: %v, %d problems", n, rules, time.Since(t0), len(ps))
		}
	}
}
