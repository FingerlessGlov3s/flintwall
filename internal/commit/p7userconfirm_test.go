package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// What follows a user's row (the second-factor enrolment, here) is dropped or moved when the commit
// that changed the row is final, not inside its confirm window. A lapsed confirm brings the row back with its
// enrolment. Controls: a confirmed commit drops it; a commit with no confirm drops it at once.
func TestUsersEnrolmentWaitsForTheConfirm(t *testing.T) {
	root := testbox.Admin("root")
	for _, change := range []string{"remove", "rename"} {
		apply := func(x *totpBox, confirm time.Duration) {
			c := x.Candidate(root)
			if change == "remove" {
				if _, err := x.Engine.Remove(root, c, system.UserPath, "alice"); err != nil {
					t.Fatal(err)
				}
			} else {
				x.Set(root, c, system.UserPath, "alice", F{"name": "alicia"})
			}
			x.MustApply(root, c, func(r *commit.Request) { r.Confirm = confirm })
		}
		gone := func(x *totpBox) bool {
			if change == "remove" {
				return !x.Engine.TOTPEnrolled("alice")
			}
			return !x.Engine.TOTPEnrolled("alice") && x.Engine.TOTPEnrolled("alicia")
		}

		// A lapse: the row is back, and so is the enrolment.
		x := newTOTPBox(t)
		x.enrol()
		apply(x, 5*time.Minute)
		if gone(x) {
			t.Errorf("%s: the enrolment was dropped inside the confirm window", change)
		}
		x.Clock.Advance(6 * time.Minute)
		x.Engine.Tick(bg)
		if !x.Engine.TOTPEnrolled("alice") || x.Engine.TOTPEnrolled("alicia") {
			t.Errorf("%s: a lapsed confirm left alice without her second factor", change)
		}

		// Control: confirmed, it goes.
		y := newTOTPBox(t)
		y.enrol()
		apply(y, 5*time.Minute)
		if err := y.Engine.Confirm(bg, root); err != nil {
			t.Fatal(err)
		}
		if !gone(y) {
			t.Errorf("%s: control: a confirmed commit left the enrolment where it was", change)
		}

		// Control: no confirm timer, at once.
		z := newTOTPBox(t)
		z.enrol()
		apply(z, 0)
		if !gone(z) {
			t.Errorf("%s: control: a commit with no confirm timer left the enrolment", change)
		}
	}
}
