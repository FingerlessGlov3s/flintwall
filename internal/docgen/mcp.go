package docgen

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/schema"
)

// MCPDir is the MCP endpoint's tool reference, relative to the site's content directory. It is written
// from the same catalogue the endpoint's tools/list serves, so the page can't drift from the tools
// (A-5608).
const MCPDir = "reference/mcp"

// mcpFiles is the MCP page.
func mcpFiles(reg *schema.Registry) map[string]string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\ngenerated: true\n---\n\n", jsonStr("MCP tools"), jsonStr("The MCP endpoint's tools, their arguments and the REST routes they run, and the routes no tool serves."))
	b.WriteString("An AI client can manage the box through the MCP endpoint, with an API token. Each tool runs the [REST API](/reference/rest/) as that token, so it can do what the token may and nothing more, and every change is audited under the token's name. Read the box's [settings reference](/reference/objects/) for what each object and field means.\n\n")
	b.WriteString(catalog.Reference(reg))
	return map[string]string{MCPDir + "/_index.md": relativize(b.String(), "/"+MCPDir+"/")}
}
