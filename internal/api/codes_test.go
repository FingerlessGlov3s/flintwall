package api_test

import (
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/codes"
)

// GET /rest/codes lists every code the registry has, with its severity, what it says and where it is
// explained, and takes no body. The controls: a code the registry does not have is not in the list, and
// the list is the registry's size, so an entry cannot go missing from it.
func TestCodesAreServed(t *testing.T) {
	b := newBox(t)
	r := b.call("GET", "/rest/codes", nil, nil)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var list []struct{ Code, Severity, Summary, Doc string }
	if err := json.Unmarshal(r.body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != len(codes.All) {
		t.Fatalf("%d codes served, %d in the registry", len(list), len(codes.All))
	}
	got := map[string]bool{}
	for _, c := range list {
		got[c.Code] = true
		want := codes.All[c.Code]
		if c.Severity != want.Severity || c.Summary != want.Summary || c.Doc != want.Doc {
			t.Errorf("%s served as %+v, registered as %+v", c.Code, c, want)
		}
	}
	for _, want := range []string{"E-FW-13", "W-FW-26", "E-TYPE", "N-HELD"} {
		if !got[want] {
			t.Errorf("%s is not in the list", want)
		}
	}
	notices := 0
	for _, c := range list {
		if c.Severity == "notice" {
			notices++
		}
		if c.Code == "N-HELD" && c.Severity != "notice" {
			t.Errorf("N-HELD is served with severity %q, want notice", c.Severity)
		}
		if c.Code == "E-TYPE" && c.Severity == "notice" {
			t.Error("control: an error code is served as a notice")
		}
	}
	if notices < 31 {
		t.Errorf("%d notice codes served, want at least 31", notices)
	}
	if got["E-NO-SUCH-CODE"] {
		t.Error("a code that does not exist is in the list")
	}
	// Only a read: a write to the route is not an answer.
	if r := b.call("POST", "/rest/codes", map[string]any{}, nil); r.status == 200 {
		t.Errorf("POST /rest/codes answered %d", r.status)
	}
}
