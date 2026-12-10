package commit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// settleSub is a subsystem that keeps what a removal destroys until the commit is final (A-2952), as
// the containers do.
type settleSub struct {
	stubSub
	settles int
}

func (s *settleSub) Settle(context.Context) error { s.settles++; return nil }

// A commit with no confirm timer is final at once; one with a timer is final when it is confirmed, and
// not before; one that lapses is never settled by that commit. The control is the first case.
func TestRemovalsAreSettledWhenACommitIsFinal(t *testing.T) {
	sub := &settleSub{stubSub: stubSub{name: "stub-settle", alone: true}}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan0"})
	b.MustApply(a, c)
	if sub.settles == 0 {
		t.Fatal("control: a commit with no confirm timer wasn't settled")
	}
	before := sub.settles
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan1"})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	if sub.settles != before {
		t.Fatalf("settled while the confirm was pending: %d, was %d", sub.settles, before)
	}
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if sub.settles != before {
		t.Errorf("a reconcile pass settled while the confirm was pending")
	}
	if err := b.Engine.Confirm(bg, a); err != nil {
		t.Fatal(err)
	}
	if sub.settles != before+1 {
		t.Errorf("not settled by the confirm: %d, was %d", sub.settles, before)
	}
	// A lapsed confirm settles what its revert removed, once, and not before: the commit's own settle is
	// held while the confirm waits, and the revert is final.
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan2"})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = time.Minute })
	n := sub.settles
	b.Clock.Advance(2 * time.Minute)
	b.Engine.Tick(bg)
	if sub.settles != n+1 {
		t.Errorf("a revert settled %d times, want 1", sub.settles-n)
	}
}

// flakySettle fails its first settles, then succeeds.
type flakySettle struct {
	stubSub
	fail, tries int
}

func (s *flakySettle) Settle(context.Context) error {
	s.tries++
	if s.tries <= s.fail {
		return errors.New("the manager is down")
	}
	return nil
}

// A settle that failed is tried again by the next clean reconcile pass and by the boot, with
// no other commit. The control is that a pass which fails to settle does not stop the next from trying.
func TestAFailedSettleIsTriedAgainByAPassAndByTheBoot(t *testing.T) {
	sub := &flakySettle{stubSub: stubSub{name: "stub-flaky", alone: true}}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
	sub.fail, sub.tries = 1, 0 // the first start settled once, with nothing to settle
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan0"})
	b.MustApply(a, c) // the commit's settle fails
	if sub.tries != 1 {
		t.Fatalf("the commit's settle: %d tries", sub.tries)
	}
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if sub.tries != 2 {
		t.Fatalf("a clean pass did not try the settle again: %d tries", sub.tries)
	}
	sub.fail, sub.tries = 1, 0
	b.Restart()
	if sub.tries == 0 {
		t.Errorf("the boot did not settle")
	}
}

// A removal is not made final while safe mode is held: a commit under it has no confirm, but safe mode's
// revert undoes it, so the subsystems are told nothing, not by the commit, nor by a reconcile pass. Leaving
// safe mode settles once. The control is the same commit with safe mode off, which settles at once.
func TestRemovalsWaitForSafeModeToBeLeft(t *testing.T) {
	sub := &settleSub{stubSub: stubSub{name: "stub-settle-safe", alone: true}}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan0"})
	b.MustApply(a, c)
	control := sub.settles
	if control == 0 {
		t.Fatal("control: a commit with safe mode off wasn't settled")
	}
	if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{}); err != nil {
		t.Fatal(err)
	}
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan1"})
	b.MustApply(a, c)
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	b.Engine.Tick(bg)
	if sub.settles != control {
		t.Fatalf("settled under safe mode: %d, was %d", sub.settles, control)
	}
	if err := b.Engine.SafeModeOff(bg, a); err != nil {
		t.Fatal(err)
	}
	if sub.settles != control+1 {
		t.Errorf("leaving safe mode settled %d times, want 1", sub.settles-control)
	}
	// Safe mode is off again: the next commit settles as before (the guard does not stay).
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan2"})
	b.MustApply(a, c)
	if sub.settles <= control+1 {
		t.Error("a commit after safe mode was left is still held")
	}
}

// Safe mode ending by a revert, by the operator's discard or by its timer: nothing is settled while it is
// held, and the revert settles once when it is done, so what the revert itself removed is made final and the
// rows it brought back have cancelled their removals first.
func TestRemovalsAreNotSettledByTheCommitsASafeModeRevertUndoes(t *testing.T) {
	for _, how := range []string{"discard", "timer"} {
		t.Run(how, func(t *testing.T) {
			sub := &settleSub{stubSub: stubSub{name: "stub-settle-revert-" + how, alone: true}}
			b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
			a := b.Session("alice")
			c := b.Candidate(a)
			b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan0"})
			b.MustApply(a, c)
			opts := commit.SafeModeOptions{}
			if how == "timer" {
				opts.Timeout = time.Hour
			}
			if _, err := b.Engine.SafeModeOn(bg, a, opts); err != nil {
				t.Fatal(err)
			}
			held := sub.settles
			c = b.Candidate(a)
			b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan1"})
			b.MustApply(a, c)
			if sub.settles != held {
				t.Fatalf("the commit under safe mode settled: %d, was %d", sub.settles, held)
			}
			if how == "discard" {
				if _, err := b.Engine.SafeModeDiscard(bg, a); err != nil {
					t.Fatal(err)
				}
			} else {
				b.Clock.Advance(2 * time.Hour)
				b.Engine.Tick(bg)
			}
			if b.Engine.SafeModeStatus() != nil {
				t.Fatal("the revert did not end safe mode")
			}
			if sub.settles != held+1 {
				t.Errorf("the revert settled %d times, want 1", sub.settles-held)
			}
		})
	}
}

// pendSub is a subsystem that is told while a commit is still open.
type pendSub struct {
	stubSub
	pends int
}

func (s *pendSub) Pending(context.Context) error { s.pends++; return nil }

// While a confirm timer or safe mode is open each tick tells the subsystems that keep removals so, as safe mode
// has no bound the subsystem could count (A-3968). Controls: ticks with nothing open say nothing, and a tick
// after the commit is confirmed or safe mode is left says nothing.
func TestOpenCommitsAreSaidToTheSubsystems(t *testing.T) {
	sub := &pendSub{stubSub: stubSub{name: "stub-pend", alone: true}}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
	a := b.Session("alice")
	b.Engine.Tick(bg)
	if sub.pends != 0 {
		t.Fatalf("control: a tick with nothing open said %d", sub.pends)
	}
	if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{}); err != nil {
		t.Fatal(err)
	}
	b.Engine.Tick(bg)
	if sub.pends == 0 {
		t.Error("a tick in safe mode said nothing")
	}
	if err := b.Engine.SafeModeOff(bg, a); err != nil {
		t.Fatal(err)
	}
	n := sub.pends
	b.Engine.Tick(bg)
	if sub.pends != n {
		t.Errorf("control: a tick after safe mode was left said %d more", sub.pends-n)
	}
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "wan9"})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	b.Engine.Tick(bg)
	if sub.pends == n {
		t.Error("a tick under a confirm timer said nothing")
	}
	if err := b.Engine.Confirm(bg, a); err != nil {
		t.Fatal(err)
	}
	n = sub.pends
	b.Engine.Tick(bg)
	if sub.pends != n {
		t.Errorf("control: a tick after the confirm said %d more", sub.pends-n)
	}
}
