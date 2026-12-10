package tool

import (
	"os"
	"strings"
	"testing"
)

// The catalogue's argument tables aren't read by the catalogue check, which reads Settings tables, so
// this reads them: every MVP argument of a tool is an argument of its run action, and every argument
// of the action is in the table. A tool with an argument nobody can set is a bug, as is one that takes
// an argument the catalogue never heard of.
func TestArgumentsMatchCatalogue(t *testing.T) {
	// The tools are in system.md, and /tool/wol in services.md.
	var all []byte
	for _, f := range []string{"system.md", "services.md"} {
		b, err := os.ReadFile("../../../docs/spec/settings/" + f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
		all = append(all, '\n')
	}
	b := all
	doc := map[string]map[string]string{} // path -> argument -> tier
	path, in := "", false
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "## "):
			path, in = "", false
			if strings.HasPrefix(l, "## /tool/") {
				path = strings.Fields(strings.TrimPrefix(l, "## "))[0]
				doc[path] = map[string]string{}
			}
		case strings.HasPrefix(l, "### "):
			in = path != "" && strings.HasPrefix(l, "### Arguments")
		case in && strings.HasPrefix(l, "| ") && !strings.HasPrefix(l, "| Argument") && !strings.HasPrefix(l, "|---"):
			cells := strings.Split(l, "|")
			doc[path][strings.TrimSpace(cells[1])] = strings.TrimSpace(cells[6])
		}
	}
	for _, o := range Objects() {
		args := map[string]bool{}
		for _, a := range o.Actions {
			if a.Name == "run" {
				for _, f := range a.Args {
					args[f.Name] = true
				}
			}
		}
		rows := doc[o.Path]
		if len(rows) == 0 {
			t.Fatalf("%s: no argument table was read, so this check proves nothing", o.Path)
		}
		for name, tier := range rows {
			if tier == "MVP" && !args[name] {
				t.Errorf("%s: %s is MVP in the catalogue and the run action has no such argument", o.Path, name)
			}
		}
		for name := range args {
			if rows[name] == "" {
				t.Errorf("%s: the run action takes %s, which the catalogue doesn't list", o.Path, name)
			}
		}
	}
}
