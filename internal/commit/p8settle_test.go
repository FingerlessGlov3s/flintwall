package commit_test

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
)

func removeAlice(t *testing.T, x *totpBox, a commit.Actor, confirm time.Duration) {
	t.Helper()
	c := x.Candidate(a)
	if _, err := x.Engine.Remove(a, c, system.UserPath, "alice"); err != nil {
		t.Fatal(err)
	}
	x.MustApply(a, c, func(r *commit.Request) { r.Confirm = confirm })
}

// A-4073: what follows a user's row waits for safe mode to end, as it waits for a confirm. Safe
// mode's revert brings the row back, and an enrolment dropped meanwhile would not come with it. Controls:
// leaving safe mode drops it (so the wait is a wait), a commit with no safe mode drops it at once (the
// existing tests), and the revert keeps it.
func TestUsersEnrolmentWaitsForSafeMode(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := x.Session("root")
	on(t, x.Box, root)
	removeAlice(t, x, root, 0)
	if !x.Engine.TOTPEnrolled("alice") {
		t.Fatal("the enrolment was dropped while safe mode is held")
	}
	if _, err := x.Engine.SafeModeDiscard(bg, root); err != nil {
		t.Fatal(err)
	}
	if !x.Engine.TOTPEnrolled("alice") {
		t.Error("a safe-mode revert brought alice back with no second factor")
	}

	y := newTOTPBox(t)
	y.enrol()
	root = y.Session("root")
	on(t, y.Box, root)
	removeAlice(t, y, root, 0)
	if err := y.Engine.SafeModeOff(bg, root); err != nil {
		t.Fatal(err)
	}
	if y.Engine.TOTPEnrolled("alice") {
		t.Error("control: leaving safe mode did not drop the enrolment of the user it removed")
	}
}

// A user removed and added back by two commits under safe mode is dropped by the first, as it would be
// without safe mode (the enrolment belongs to the old row): the steps are done commit by commit.
func TestSafeModeSettlesEachCommit(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := x.Session("root")
	on(t, x.Box, root)
	removeAlice(t, x, root, 0)
	addUser(t, x.Box, root, "alice", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	if err := x.Engine.SafeModeOff(bg, root); err != nil {
		t.Fatal(err)
	}
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("the new alice has the old alice's second factor")
	}
}

// A user added and removed again under safe mode has no row at the checkpoint and none at the end, and an
// enrolment made between: the steps done commit by commit drop it, as they would without safe mode. A
// comparison of the checkpoint with the end would not see the user at all.
func TestSafeModeDropsWhatAUserAddedAndRemovedLeft(t *testing.T) {
	x := newTOTPBox(t)
	root := x.Session("root")
	on(t, x.Box, root)
	addUser(t, x.Box, root, "dave", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	x.enrolAs("dave")
	if !x.Engine.TOTPEnrolled("dave") {
		t.Fatal("setup: dave has no enrolment")
	}
	c := x.Candidate(root)
	if _, err := x.Engine.Remove(root, c, system.UserPath, "dave"); err != nil {
		t.Fatal(err)
	}
	x.MustApply(root, c)
	if !x.Engine.TOTPEnrolled("dave") {
		t.Fatal("the enrolment was dropped while safe mode is held")
	}
	if err := x.Engine.SafeModeOff(bg, root); err != nil {
		t.Fatal(err)
	}
	if x.Engine.TOTPEnrolled("dave") {
		t.Error("the enrolment of a user added and removed under safe mode is still there")
	}
}

// The values of a claim that ended under safe mode stay until it ends, so a revert brings the
// claim back with them. Control: leaving safe mode releases them.
func TestManagedValuesWaitForSafeMode(t *testing.T) {
	for _, leave := range []string{"discard", "off"} {
		t.Run(leave, func(t *testing.T) {
			b, a, ids := grantBox(t, F{"on-release": "clear"})
			const want = "2001:db8::5/64"
			if _, err := b.Engine.ManagedWrite(bg, owner("vpn"), fake.Tunnel.Path, "tun0", F{"address": want}); err != nil {
				t.Fatal(err)
			}
			on(t, b, a)
			c := b.Candidate(a)
			if _, err := b.Engine.Remove(a, c, fake.Grant.Path, ids["grant"]); err != nil {
				t.Fatal(err)
			}
			b.MustApply(a, c)
			if b.HasAudit("managed.release") {
				t.Fatal("the values were released while safe mode is held")
			}
			if leave == "discard" {
				if _, err := b.Engine.SafeModeDiscard(bg, a); err != nil {
					t.Fatal(err)
				}
				if got := tunnelAddress(t, b); got != want {
					t.Errorf("after the revert the claim came back with %q, want %q", got, want)
				}
				return
			}
			if err := b.Engine.SafeModeOff(bg, a); err != nil {
				t.Fatal(err)
			}
			if !b.HasAudit("managed.release") {
				t.Error("control: leaving safe mode did not release the values")
			}
		})
	}
}

// A-4073: a stop after a confirm clears its guard and before the steps it owed leaves them done
// at the next start. Controls: the same confirm with no stop, and the same stop for safe mode.
func TestWhatAConfirmOrSafeModeOwesIsDoneAfterACrash(t *testing.T) {
	for _, kind := range []string{"confirm", "safe"} {
		for _, crash := range []bool{false, true} {
			name := kind + " crash=" + map[bool]string{false: "no", true: "yes"}[crash]
			t.Run(name, func(t *testing.T) {
				x := newTOTPBox(t)
				x.enrol()
				root := x.Session("root")
				stop := false
				x.Options.Probe = func(p string) {
					if stop && (strings.HasSuffix(p, "confirm:cleared") || strings.HasSuffix(p, "safe-off:cleared")) {
						panic("power cut")
					}
				}
				x.Restart()
				root = x.Session("root")
				if kind == "confirm" {
					removeAlice(t, x, root, 5*time.Minute)
				} else {
					on(t, x.Box, root)
					removeAlice(t, x, root, 0)
				}
				if !x.Engine.TOTPEnrolled("alice") {
					t.Fatal("setup: the enrolment is gone before the commit is final")
				}
				stop = crash
				func() {
					defer func() {
						if r := recover(); r == nil && crash {
							t.Fatal("the stop did not happen")
						}
					}()
					var err error
					if kind == "confirm" {
						err = x.Engine.Confirm(bg, root)
					} else {
						err = x.Engine.SafeModeOff(bg, root)
					}
					if err != nil {
						t.Fatal(err)
					}
				}()
				stop = false
				x.Options.Probe = nil
				if crash {
					if !x.Engine.TOTPEnrolled("alice") {
						t.Fatal("setup: the steps ran before the stop point")
					}
					x.Restart()
				}
				if x.Engine.TOTPEnrolled("alice") {
					t.Error("the enrolment of the removed user is still there")
				}
			})
		}
	}
}
