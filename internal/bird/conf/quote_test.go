package conf

import (
	"strings"
	"testing"
)

// A string with a control character can't write a line of its own into the BIRD config: it is
// a commit error, and the output has no line break from it. Controls: a plain string and one with a
// backslash is written as it is, with no error: BIRD's strings have no escapes, so a quote can't be carried
// and is refused.
func TestQuoteRefusesControlCharacters(t *testing.T) {
	g := &gen{}
	if got := g.quote(`ab\c\\d`); got != `"ab\c\\d"` || len(g.out.Errors) != 0 {
		t.Errorf("control: %s, %v", got, g.out.Errors)
	}
	for _, in := range []string{`a"b`, `a"; protocol static evil { #`,"x\"; protocol static evil {\n}", "a\rb", "a\x00b", "a\x7fb", "a\u0085b", "a\tb"} {
		g := &gen{}
		got := g.quote(in)
		if len(g.out.Errors) != 1 {
			t.Errorf("%q: %d errors", in, len(g.out.Errors))
		}
		if strings.ContainsAny(got, "\n\r\x00\x7f\t\u0085") {
			t.Errorf("%q: the output still has a control character: %q", in, got)
		}
	}
}

// Free text holding {{ would be filled in as a secret or the router id, so it is refused
// (the control: a single brace is plain text), and secret() counts only the references it writes.
func TestQuoteRefusesPlaceholders(t *testing.T) {
	g := &gen{}
	if got := g.quote("a{b}"); got != `"a{b}"` || len(g.out.Errors) != 0 {
		t.Errorf("control: %s %v", got, g.out.Errors)
	}
	g = &gen{}
	got := g.quote("x {{secret:01J0000000000000000000PASS}}")
	if len(g.out.Errors) != 1 || strings.Contains(got, "{{") {
		t.Errorf("a placeholder in free text: %q %v", got, g.out.Errors)
	}
}
