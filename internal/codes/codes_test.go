package codes

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every code the product raises is registered, and the registry has no code nothing raises: that is
// test/repo (TestEveryCodeLiteralIsRegistered). These tests read the registry itself.

var heading = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*#*\s*$`)

// slug is a heading's anchor, as the docs site makes it: lower case, punctuation gone, spaces to hyphens.
func slug(h string) string {
	h = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(h), "`", ""))
	h = regexp.MustCompile(`[^\w\- ]`).ReplaceAllString(h, "")
	return strings.ReplaceAll(h, " ", "-")
}

func anchors(t *testing.T, file string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../docs/spec", filepath.FromSlash(file)))
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	inFence := false
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(l, "```") {
			inFence = !inFence
		}
		if inFence {
			continue
		}
		if m := heading.FindStringSubmatch(l); m != nil {
			out[slug(m[1])] = true
		}
	}
	return out
}

var internalID = regexp.MustCompile(`\b(?:[ADNS]-\d{2,4}|R\d\d-\d+|L-\d+|P\d-\d+-\d+)\b`)

// severityOf is the severity a code's prefix says: E- is an error, W- a warning and N- a notice.
func severityOf(c string) string {
	switch {
	case strings.HasPrefix(c, "W-"):
		return Warning
	case strings.HasPrefix(c, "N-"):
		return Notice
	}
	return Error
}

// Every entry says what it is, is of the severity its prefix says, and points at a heading that is on
// the page it names.
func TestCodesDocumented(t *testing.T) {
	cache := map[string]map[string]bool{}
	for c, v := range All {
		if v.Severity != severityOf(c) {
			t.Errorf("%s: severity %q, want %q", c, v.Severity, severityOf(c))
		}
		if strings.TrimSpace(v.Summary) == "" || v.Summary == c {
			t.Errorf("%s has no summary", c)
		}
		if internalID.MatchString(v.Summary) {
			t.Errorf("%s: the summary names an internal id: %s", c, v.Summary)
		}
		file, anchor, ok := strings.Cut(v.Doc, "#")
		if !ok || anchor == "" {
			t.Errorf("%s: Doc %q is not file#anchor", c, v.Doc)
			continue
		}
		a, seen := cache[file]
		if !seen {
			a = anchors(t, file)
			cache[file] = a
		}
		if a == nil {
			t.Errorf("%s: the page %s is not under docs/spec", c, file)
		} else if !a[anchor] {
			t.Errorf("%s: no heading %q on %s", c, anchor, file)
		}
	}
}

// A notice is registered as one, and the severity check fails for a notice entered as anything else.
func TestNoticesAreNotices(t *testing.T) {
	n := 0
	for c, v := range All {
		if strings.HasPrefix(c, "N-") {
			n++
			if v.Severity != Notice {
				t.Errorf("%s: severity %q, want notice", c, v.Severity)
			}
		} else if v.Severity == Notice {
			t.Errorf("%s: a notice with a prefix that is not N-", c)
		}
	}
	if n < 31 {
		t.Errorf("%d notice codes registered, want at least 31", n)
	}
	// The control: the rule names a wrong severity for a notice, an error and a warning.
	if severityOf("N-HELD") != Notice || severityOf("W-FW-26") != Warning || severityOf("E-TYPE") != Error {
		t.Error("severityOf does not follow the prefix")
	}
	if All["N-HELD"].Severity == Error {
		t.Error("control: N-HELD is registered as an error")
	}
}

// The control: a heading that is not there is not found, and one that is, is.
func TestCodesDocumentedCanFail(t *testing.T) {
	a := anchors(t, "settings/firewall.md")
	if len(a) == 0 {
		t.Fatal("no anchors read from the firewall page")
	}
	if a["no-such-heading-anywhere"] {
		t.Error("an anchor that is not there was found")
	}
	if !a["firewallpolicy"] {
		t.Error("the anchor of /firewall/policy was not found")
	}
	if anchors(t, "settings/no-such-page.md") != nil {
		t.Error("a page that is not there has anchors")
	}
}

// A code the catalogue defines, as a bullet or a table row that starts with it, is one a check raises:
// a catalogue code that is in no source is a promise nothing keeps.
func TestCatalogueCodesAreRegistered(t *testing.T) {
	def := regexp.MustCompile(`^(?:- \*\*|- (?:Error |Warning |Notice )?|\| )([EWN]-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)`)
	files, _ := filepath.Glob("../../docs/spec/settings/*.md")
	if len(files) < 5 {
		t.Fatal("no catalogue files")
	}
	var bad []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			if m := def.FindStringSubmatch(l); m != nil {
				// A row that says it is not built, or not shown, is honest about it.
				if low := strings.ToLower(l); strings.Contains(low, "not built") || strings.Contains(low, "not shown") {
					continue
				}
				if _, ok := All[m[1]]; !ok {
					bad = append(bad, filepath.Base(f)+":"+itoa(i+1)+" "+m[1])
				}
			}
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d codes are defined in the catalogue and raised nowhere:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

// A summary is a sentence a person wrote, not text cut from a message or pasted from a table. The registry
// was made once by a program, and these are the marks that machine text left. Each rule has a case that fails it, below.

var (
	placeholder = regexp.MustCompile(`<[a-z-]*value>|\.\.\.|…| [,;)]|\s\.(?:\s|$)|\s:\s`)
	// tableCell is a catalogue table row pasted in: a type, a default and a tier where a sentence should be.
	tableCell = regexp.MustCompile(`\b(MVP|Later|Omit)\b.*\b(live|flap|restart|yes)\b|^(string|int|bool|enum|list)\b[ ,]`)
)

// startsAsASentence is a capital letter, or the name of a setting or a path (kebab-case, with an =, a / or a digit in
// its first word), which is lower case where it is written. A lower case word of plain speech is a cut fragment.
func startsAsASentence(s string) bool {
	if s[0] >= 'A' && s[0] <= 'Z' {
		return true
	}
	first, _, _ := strings.Cut(s, " ")
	return strings.ContainsAny(first, "-=/0123456789")
}

// summaryProblem says what is wrong with a summary, or "" when it reads as written by hand.
func summaryProblem(code, s string) string {
	switch {
	case len(s) < 25:
		return "shorter than 25 characters"
	case len(s) > 220:
		return "longer than 220 characters: a summary is one line"
	case !startsAsASentence(s):
		return "does not start with a capital letter or a setting's name"
	case !strings.HasSuffix(s, "."):
		return "does not end with a full stop"
	case placeholder.MatchString(s):
		return "holds a placeholder, an ellipsis or a gap where a word was taken out"
	case tableCell.MatchString(s):
		return "reads like a catalogue table row"
	case strings.Contains(s, code):
		return "repeats its own code"
	}
	return ""
}

func TestEverySummaryIsASentence(t *testing.T) {
	bad := 0
	for c, v := range All {
		if p := summaryProblem(c, v.Summary); p != "" {
			bad++
			if bad <= 30 {
				t.Errorf("%s: %s: %q", c, p, v.Summary)
			}
		}
	}
	if bad > 30 {
		t.Errorf("%d summaries in all", bad)
	}
}

// No two codes say the same thing, except in groups the registry allows: a stock line says nothing about which code it is.
func TestNoTwoCodesShareASummary(t *testing.T) {
	by := map[string][]string{}
	for c, v := range All {
		by[v.Summary] = append(by[v.Summary], c)
	}
	for s, cs := range by {
		if len(cs) > 1 {
			sort.Strings(cs)
			t.Errorf("%v share the summary %q", cs, s)
		}
	}
}

// The control: each kind of machine text is found, and a good sentence is not.
func TestSummaryCheckCanFail(t *testing.T) {
	for _, bad := range []string{
		"a lower case fragment of a message that goes on for a while.",
		"Cut off in the middle of a thought so it ends with...",
		"Ends with no full stop at all, which a sentence does",
		"Has a hole where a word was taken out , like this one.",
		"Wants <value> in it, which is a placeholder left behind.",
		"Short.",
		"int, 1-65535 4460 - ntsport MVP restart TCP",
		"Says E-X-1 inside its own sentence about E-X-1.",
	} {
		if summaryProblem("E-X-1", bad) == "" {
			t.Errorf("accepted %q", bad)
		}
	}
	if p := summaryProblem("E-X-1", "The setting is on while another one it needs is off, so it does nothing."); p != "" {
		t.Errorf("refused a good sentence: %s", p)
	}
}
