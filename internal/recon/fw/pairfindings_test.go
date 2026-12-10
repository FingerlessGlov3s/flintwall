package fw

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// T-UI-35: a finding belongs to the pair it names, whole. A pair whose name is the start of another's
// (INTERNET -> PUBLIC and INTERNET -> PUBLIC2) is not given the other's findings.
func TestMentionsPairWholeNames(t *testing.T) {
	cases := []struct {
		msg  string
		p    fwschema.Pair
		want bool
	}{
		{"zone pair INTERNET -> PUBLIC2 is stateless", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, false},
		{"zone pair INTERNET -> PUBLIC2 is stateless", fwschema.Pair{From: "INTERNET", To: "PUBLIC2"}, true},
		{"zone pair INTERNET -> PUBLIC is stateless", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, true},
		{"zone pair XINTERNET -> PUBLIC is stateless", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, false},
		{"zone pair INTERNET -> PUBLIC2 is stateless but INTERNET -> PUBLIC is not", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, true},
		{"pair INTERNET>PUBLIC2 only", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, false},
		{"pair INTERNET>PUBLIC.", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, true},
		{"zone pair INTERNET -> PUBLIC, and", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, true},
		{"zone pair INTERNET -> PUBLIC-DMZ", fwschema.Pair{From: "INTERNET", To: "PUBLIC"}, false},
	}
	for _, c := range cases {
		if got := MentionsPair(c.msg, c.p); got != c.want {
			t.Errorf("%q for %v: got %v, want %v", c.msg, c.p, got, c.want)
		}
	}
}

// A-5191: a finding the check makes once for each duplicate pair row is listed for the pair once, and the chip counts
// what is listed. The controls: a different finding for the same pair, and one for another pair, are kept or left out.
func TestPairFindingsAreDistinct(t *testing.T) {
	pair := fwschema.Pair{From: "U2NET", To: "U2PUB"}
	dup := schema.Problem{Code: "W-FW-03", Message: "zone pair U2NET -> U2PUB is stateless"}
	other := schema.Problem{Code: "W-FW-09", Message: "zone pair U2NET -> U2PUB has two policy rows"}
	elsewhere := schema.Problem{Code: "W-FW-03", Message: "zone pair U2NET -> U2PUB2 is stateless"}
	got := pairFindingLines([]schema.Problem{dup, dup, other, elsewhere, dup, other}, pair)
	want := []string{"W-FW-03: " + dup.Message, "W-FW-09: " + other.Message}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := pairFindingLines([]schema.Problem{dup}, pair); len(got) != 1 {
		t.Errorf("one finding: %q", got)
	}
	if got := pairFindingLines(nil, pair); len(got) != 0 {
		t.Errorf("none: %q", got)
	}
}
