package cli

import "testing"

// DOCS-CLI-1: every command the CLI has is in the table with a help line, which is what the reference
// is generated from. The control is a name in neither list.
func TestCommandTableHasEveryCommandWithHelp(t *testing.T) {
	tab := CommandTable()
	if len(tab) != len(rootCommands)+len(objectCommands) {
		t.Fatalf("%d commands in the table, %d in the lists", len(tab), len(rootCommands)+len(objectCommands))
	}
	seen := map[string]bool{}
	for _, c := range tab {
		if c.Help == "" {
			t.Errorf("%s has no help", c.Name)
		}
		seen[c.Scope+" "+c.Name] = true
	}
	for _, n := range []string{"commit", "print", "wol"} {
		found := false
		for _, c := range tab {
			found = found || c.Name == n
		}
		if !found {
			t.Errorf("%s is missing from the table", n)
		}
	}
	for _, c := range tab {
		if c.Name == "no-such-command" {
			t.Error("a command nobody has")
		}
	}
}
