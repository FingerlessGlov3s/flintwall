package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2933: undoing a rebase puts the candidate back on the base it had, so the conflict
// it resolved is a conflict again; it does not keep the candidate's own value on the new base,
// where it would overwrite the other session's commit unflagged. Redo makes the rebase again. The
// expected values are the two sessions' own: bob's 1300 is what running holds, alice's 1400 is
// what she staged. Controls: before the rebase the commit is refused for the conflict, and after
// a redo of "theirs" bob's value stands.
func TestUndoingARebaseBringsTheConflictBack(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(bob, cb)
	if rep := b.Commit(alice, ca); rep.Status != commit.StatusRejected || len(rep.Conflicts) == 0 {
		t.Fatalf("control: alice's commit should conflict with bob's: %s", rep.Status)
	}

	if _, err := b.Engine.Rebase(alice, ca, "theirs"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Undo(alice, ca, false); err != nil {
		t.Fatal(err)
	}
	rep := b.Commit(alice, ca)
	if rep.Status != commit.StatusRejected || len(rep.Conflicts) == 0 {
		t.Errorf("after undoing the rebase: %s, %d conflicts, mtu %s; want the conflict back", rep.Status, len(rep.Conflicts), mtuOf(t, b, "wan0"))
	}
	if got := mtuOf(t, b, "wan0"); got != "1300" {
		t.Fatalf("bob's commit was overwritten: mtu %s", got)
	}

	// Redo is the rebase again: bob's value wins and there's nothing left to commit.
	if _, err := b.Engine.Undo(alice, ca, true); err != nil {
		t.Fatal(err)
	}
	if rep := b.Commit(alice, ca); rep.Status == commit.StatusRejected {
		t.Errorf("after redoing the rebase: %s, %d conflicts", rep.Status, len(rep.Conflicts))
	}
	if got := mtuOf(t, b, "wan0"); got != "1300" {
		t.Errorf("after redoing theirs: mtu %s, want bob's 1300", got)
	}
}

// Housekeeping keeps every base a step can go back to: with history kept to one commit, the
// revision the candidate stood on before its rebase is still there for the undo, and the conflict
// comes back rather than the undo failing.
func TestHousekeepingKeepsAStepsBase(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 1 })
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca, cb := b.Candidate(alice), b.Candidate(bob)
	b.Set(alice, ca, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(bob, cb)
	if _, err := b.Engine.Rebase(alice, ca, "theirs"); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"x", "y"} { // later commits, so only the steps hold the old base
		c := b.Candidate(bob)
		b.Set(bob, c, fake.Link.Path, "wan0", F{"alias": alias})
		b.MustApply(bob, c)
	}
	if err := b.Engine.Housekeep(bg, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.HistoryAt(1); err != nil {
		t.Errorf("the base the undo goes back to was pruned: %v", err)
	}
	if _, err := b.Engine.Undo(alice, ca, false); err != nil {
		t.Fatal(err)
	}
	if rep := b.Commit(alice, ca); rep.Status != commit.StatusRejected || len(rep.Conflicts) == 0 {
		t.Errorf("after housekeeping and an undo: %s, %d conflicts", rep.Status, len(rep.Conflicts))
	}
	// Control: with the candidate gone, nothing holds revision 1, and it is pruned.
	if err := b.Engine.Discard(alice, ca); err != nil {
		t.Fatal(err)
	}
	if err := b.Engine.Housekeep(bg, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.HistoryAt(1); err == nil {
		t.Error("control: revision 1 was kept with nothing standing on it")
	}
}
