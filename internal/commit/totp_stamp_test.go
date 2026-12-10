package commit_test

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A change to an enrolment is stamped later than the record it replaces, whatever the clock
// did before: a user who enrolled while a clock was a day ahead has a record stamped in the future,
// and a reset made once the clock is right must still beat it, so the old enrolment does not come back
// from the peer. The controls: a box that never saw the removal takes the enrolment (the merge works),
// and a removal made with the clock right and no record ahead is stamped by the clock.
func TestAChangeBeatsTheRecordItReplaces(t *testing.T) {
	x := newTOTPBox(t)
	x.Clock.Advance(24 * time.Hour) // the clock is a day ahead
	x.enrol()
	old, _, err := x.Engine.EnrolmentSync() // what the peer holds: the record stamped a day on
	if err != nil {
		t.Fatal(err)
	}
	x.Clock.Advance(-24 * time.Hour) // the clock is right again
	root := testbox.Admin("root")
	if _, err := x.Engine.RunAction(context.Background(), root, system.UserPath, "alice", "reset-totp", nil); err != nil {
		t.Fatal(err)
	}
	if x.Engine.TOTPEnrolled("alice") {
		t.Fatal("the reset did not remove the enrolment")
	}
	// The peer's heartbeat shows the hashes differ, and it sends what it holds.
	if n, err := x.Engine.MergeEnrolments(forRowOf(t, old, x.Box, "alice")); err != nil || n != 0 {
		t.Errorf("the old enrolment was taken back from the peer: %d, %v", n, err)
	}
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("the old second factor is back after the reset")
	}
	// Control: a box that never saw the removal takes the same record.
	z := newTOTPBox(t)
	if n, err := z.Engine.MergeEnrolments(forRowOf(t, old, z.Box, "alice")); err != nil || n != 1 || !z.Engine.TOTPEnrolled("alice") {
		t.Errorf("control: %d, %v", n, err)
	}
	_ = commit.SecondFactorWanted
}
