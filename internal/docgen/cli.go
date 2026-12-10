package docgen

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/cli"
)

// CLIDir is the command line's reference, relative to the site's content directory. Every file under it
// is generated, from the table the CLI's own help reads.
const CLIDir = "reference/cli"

// cliFiles is the command line's page.
func cliFiles() map[string]string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\ngenerated: true\n---\n\n", jsonStr("Command line"), jsonStr("Every command of the command line, with its one-line help."))
	b.WriteString("The command line is a menu tree of the same objects the [settings reference](/reference/objects/) lists, and `?` at any point shows what can be typed there. These are its commands, as that help gives them. Changes are staged in a candidate and take effect at `commit`, as in the [REST API](/reference/rest/).\n\n")
	section := func(title, scope, intro string) {
		fmt.Fprintf(&b, "## %s\n\n%s\n\n| Command | What it does | Where |\n|---|---|---|\n", title, intro)
		for _, c := range cli.CommandTable() {
			if c.Scope != scope {
				continue
			}
			where := c.When
			if where == "" {
				where = "everywhere it applies"
				if scope == "any menu" {
					where = "any menu"
				}
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", c.Name, cell(c.Help), cell(where))
		}
		b.WriteString("\n")
	}
	section("Commands that work from any menu", "any menu", "These are typed at the root or in any menu, and work from anywhere.")
	section("Commands on every object", "an object", "These are typed at an object's menu. An object that cannot do one, such as a single object with no `add`, does not list it. "+cli.CommandsNote)
	b.WriteString("An object's own actions are listed on its page in the [settings reference](/reference/objects/), and run by name at its menu or with `action <name>`.\n")
	return map[string]string{CLIDir + "/_index.md": relativize(b.String(), "/"+CLIDir+"/")}
}
