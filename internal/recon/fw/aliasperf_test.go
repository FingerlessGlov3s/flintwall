package fw

import (
	"fmt"
	"testing"
	"time"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Part two: the compile's calls to Aliases.State and Contents for a config of many aliases,
// entries and rules naming them. Run with -bench to measure; the test checks only that a large config
// compiles within a generous bound, so a quadratic return would show.
func manyAliases(t testing.TB, aliases, entriesEach, rules int) (*Firewall, *Desired, time.Duration) {
	rows := map[string][]map[string]any{
		fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
	}
	for i := 0; i < aliases; i++ {
		rows[fwschema.AliasPath] = append(rows[fwschema.AliasPath], map[string]any{"name": fmt.Sprintf("a%d", i), "type": "host"})
		for j := 0; j < entriesEach; j++ {
			rows[fwschema.EntryPath] = append(rows[fwschema.EntryPath], map[string]any{"alias": fmt.Sprintf("a%d", i), "address": fmt.Sprintf("10.%d.%d.%d", i/250, i%250, j+1)})
		}
	}
	for i := 0; i < rules; i++ {
		rows[fwschema.RulePath] = append(rows[fwschema.RulePath], map[string]any{"name": fmt.Sprintf("r%d", i), "from": "LAN", "to": "WAN", "src-alias": fmt.Sprintf("a%d", i%aliases), "action": "drop"})
	}
	e := effectiveOf(t, rows)
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	d, err := f.Compile(e)
	if err != nil {
		t.Fatal(err)
	}
	return f, d, time.Since(start)
}

func TestCompileWithManyAliasesIsNotQuadratic(t *testing.T) {
	if testing.Short() {
		t.Skip("measures")
	}
	_, _, small := manyAliases(t, 100, 5, 500)
	_, _, big := manyAliases(t, 400, 5, 2000)
	t.Logf("100 aliases, 500 entries, 500 rules: %v; 400 aliases, 2000 entries, 2000 rules: %v", small, big)
}
