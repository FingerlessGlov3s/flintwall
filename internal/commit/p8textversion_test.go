package commit_test

import (
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// A-4077: the text import does not believe any version in its header. One newer than this build
// says so and stages nothing (the JSON import refuses it too), version 1, whose changes have no text form,
// is refused with the way out, and a header that is not a number is refused rather than read as this build's.
// Controls: the same lines under this build's version, and under version 2, are read.
func TestTextImportRefusesWhatItCannotReadByItsHeader(t *testing.T) {
	const line = "/system/console set serial=no\n"
	head := func(v string) string { return "# Flintwall config, schema version " + v + ", box flintwall, revision 1 (running), 2026-11-16T09:30:00Z\n" }
	try := func(text string) (staged int, err error) {
		b := testbox.New(t)
		a := b.Session("root")
		c := b.Candidate(a)
		if _, err := b.Engine.ImportText(a, c, text, commit.TextImportOptions{Merge: true}); err != nil {
			return 0, err
		}
		d, derr := b.Engine.Diff(a, c)
		if derr != nil {
			t.Fatal(derr)
		}
		return len(d.Rows), nil
	}
	cur := fmt.Sprint(schema.Version)
	for _, ok := range []string{head(cur) + line, line} {
		if n, err := try(ok); err != nil || n == 0 {
			t.Errorf("control: this build's words: %d rows, %v", n, err)
		}
	}
	for _, tc := range []struct{ name, text, want string }{
		{"newer", head(fmt.Sprint(schema.Version+1)) + line, "update the box first"},
		{"far newer", head("99") + line, "update the box first"},
		{"version 1", head("1") + line, "import it as JSON"},
		{"zero", head("0") + line, "not a whole number"},
		{"not a number", head("two") + line, "not a whole number"},
	} {
		n, err := try(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) || n != 0 {
			t.Errorf("%s: staged %d, error %v, want it to say %q", tc.name, n, err, tc.want)
		}
	}
}
