package cli

import (
	"strings"
	"testing"
)

// A field the box makes (M8-2-BOXSET) is left out of what Tab offers and what help lists for a command that
// takes fields, and its own help says so. The fields beside it are still offered: that is the control.
func TestComputedFieldsAreLeftOutOfCompletion(t *testing.T) {
	f := newFixture(t)
	s := f.session()
	const path = "/system/user/api-token"
	for _, cmd := range []string{"add", "set", "unset"} {
		_, got := s.Complete(path + " " + cmd + " ")
		for _, w := range []string{"name", "comment"} {
			want := w
			if cmd != "unset" {
				want += "="
			}
			if !contains(got, want) {
				t.Errorf("%s: Tab offers %v, missing the control %s", cmd, got, want)
			}
		}
		for _, bad := range []string{"token-id", "created"} {
			for _, g := range got {
				if strings.HasPrefix(g, bad) {
					t.Errorf("%s: Tab offers %s", cmd, g)
				}
			}
		}
	}
	// Reading them is still fine: print and get offer every field.
	if _, got := s.Complete(path + " print "); !contains(got, "token-id") || !contains(got, "created") {
		t.Errorf("print should still name the fields the box makes: %v", got)
	}
	s.out.Reset()
	s.help(s.s.Find(path), []string{"add"})
	h := s.out.String()
	if strings.Contains(h, "token-id=") || strings.Contains(h, "created=") || !strings.Contains(h, "comment=") {
		t.Errorf("help for add:\n%s", h)
	}
	s.out.Reset()
	s.fieldHelp(s.s.Find(path).Object.Field("token-id"))
	if !strings.Contains(s.out.String(), "set by the box") {
		t.Errorf("field help:\n%s", s.out.String())
	}
}
