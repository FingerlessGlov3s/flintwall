package docgen

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/codes"
)

// The codes page has every code the registry holds with its words, once, and says how many there are; a
// code that is not registered is not on it, and the page names no internal id.
func TestCodesPageHasEveryCode(t *testing.T) {
	page := codesFiles()[CodesDir+"/_index.md"]
	if page == "" {
		t.Fatal("no codes page")
	}
	for c, v := range codes.All {
		row := "| `" + c + "` | " + v.Severity + " |"
		if strings.Count(page, row) != 1 {
			t.Errorf("%s is on the page %d times", c, strings.Count(page, row))
		}
	}
	if !strings.Contains(page, "There are ") {
		t.Error("the page does not say how many")
	}
	if !strings.Contains(page, "| `N-HELD` | notice |") {
		t.Error("the page has no notice row for N-HELD")
	}
	if !strings.Contains(page, "`N-`") || !strings.Contains(page, "needs no acknowledgement") {
		t.Error("the page's intro does not say what an N- notice is")
	}
	if strings.Contains(page, "`E-NO-SUCH-CODE`") {
		t.Error("control: a code that is not registered is on the page")
	}
	if internalID.MatchString(page) {
		t.Error("the page names an internal id")
	}
}
