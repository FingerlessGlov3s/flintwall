package docgen

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/codes"
)

// CodesDir is the page of every error and warning code, relative to the site's content directory.
// Every file under it is generated, from the registry the API serves at /rest/codes.
const CodesDir = "reference/codes"

// codesFiles is the codes page: every code the registry holds, in order, with what it says. An object's
// own page lists the codes its rules raise; this lists them all, including the ones no object owns.
func codesFiles() map[string]string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\ngenerated: true\n---\n\n", jsonStr("Errors, warnings and notices"), jsonStr("Every error, warning and notice code, with what it says."))
	b.WriteString("A code starting `E-` refuses a change, one starting `W-` is a warning that a commit holds until it is acknowledged (see the [REST API](/reference/rest/)), and one starting `N-` is a notice: information a commit report carries that needs no acknowledgement. Each object's page in the [settings reference](/reference/objects/) lists the codes its own rules raise. The list is also served as JSON, with the same words, at `GET /rest/codes`.\n\n")
	fmt.Fprintf(&b, "There are %d codes.\n\n| Code | Kind | What it says |\n|---|---|---|\n", len(codes.All))
	for _, c := range codes.Sorted() {
		v := codes.All[c]
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", c, v.Severity, cell(v.Summary))
	}
	return map[string]string{CodesDir + "/_index.md": relativize(b.String(), "/"+CodesDir+"/")}
}
