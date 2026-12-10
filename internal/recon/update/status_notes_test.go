package update

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/fetch"
)

// A-2376: an offer's line carries its release notes, indented under it, or why it has none; an offer
// with no notes is the one line it always was (the control).
func TestOfferLineCarriesNotes(t *testing.T) {
	base := fetch.Offer{Version: "1.2.0", Channel: "stable", Severity: "bugfix", Alpine: "v3.24", Size: 100, Status: "available"}
	plain := offerLine(base)
	if strings.Contains(plain, "\n") || strings.Contains(plain, "release notes") {
		t.Fatalf("control: %q", plain)
	}
	with := base
	with.Notes = "Fixes the clock.\nNothing else.\n"
	got := offerLine(with)
	if got != plain+"\n  release notes:\n  Fixes the clock.\n  Nothing else." {
		t.Errorf("%q", got)
	}
	bad := base
	bad.NotesProblem = "the release notes don't match the index's SHA-256"
	if got := offerLine(bad); got != plain+"\n  release notes: the release notes don't match the index's SHA-256" {
		t.Errorf("%q", got)
	}
}
