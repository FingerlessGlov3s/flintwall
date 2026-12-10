package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// What follows a commit's outcome (a renamed user's second-factor enrolment going with the
// row) is done at the next start when the core stopped between the outcome and those steps. The
// control is the same rename with no crash.
func TestWhatFollowsAnOutcomeIsDoneAfterACrashThere(t *testing.T) {
	rename := func(x *totpBox) {
		root := testbox.Admin("root")
		c := x.Candidate(root)
		if _, _, err := x.Engine.Set(root, c, system.UserPath, "alice", F{"name": "alicia"}, false); err != nil {
			t.Fatal(err)
		}
		x.Commit(root, c)
	}

	// Control: with no crash the enrolment follows the row at once.
	x := newTOTPBox(t)
	x.enrol()
	rename(x)
	if x.Engine.TOTPEnrolled("alice") || !x.Engine.TOTPEnrolled("alicia") {
		t.Fatal("control: the enrolment did not follow the rename")
	}

	// The crash: stopped just after the outcome.
	y := newTOTPBox(t)
	y.enrol()
	crash := false
	y.Options.Probe = func(p string) {
		if crash && strings.HasSuffix(p, "outcome:after") {
			panic("power cut")
		}
	}
	y.Restart()
	crash = true
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the crash did not happen")
			}
		}()
		rename(y)
	}()
	crash = false
	y.Options.Probe = nil
	y.Restart()
	if y.Engine.TOTPEnrolled("alice") {
		t.Error("after the restart the old name still has the enrolment")
	}
	if !y.Engine.TOTPEnrolled("alicia") {
		t.Error("after the restart the renamed user has no enrolment")
	}
}
