package commit_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// Auto-commit's core half (D-05): the session's mode marks its commits, and one rollback
// undoes a session.

func autoOn(t *testing.T, b *testbox.Box, a commit.Actor) {
	t.Helper()
	if err := b.Engine.SetCommitMode(a, commit.CommitAuto); err != nil {
		t.Fatal(err)
	}
}

func headRev(b *testbox.Box) int {
	rev, _ := b.Engine.Running()
	return rev
}

// A commit is marked auto only when its session is in auto mode at the time, and history
// can list one session's commits alone.
func TestAutoModeMarksTheSessionsCommits(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	autoOn(t, b, alice)
	setMTU(t, b, alice, 1400)
	setMTU(t, b, bob, 1300)
	setMTU(t, b, alice, 1200)
	rev := headRev(b)
	want := map[int]bool{rev - 2: true, rev - 1: false, rev: true}
	for r, auto := range want {
		h, err := b.Engine.HistoryAt(r)
		if err != nil {
			t.Fatal(err)
		}
		if h.Auto != auto {
			t.Errorf("commit %d by %s: auto %v, want %v", r, h.Author, h.Auto, auto)
		}
	}
	// Back to staged: no longer marked.
	if err := b.Engine.SetCommitMode(alice, commit.CommitStaged); err != nil {
		t.Fatal(err)
	}
	setMTU(t, b, alice, 1100)
	if h, _ := b.Engine.HistoryAt(headRev(b)); h.Auto {
		t.Errorf("a staged commit marked auto: %+v", h)
	}
	mine, err := b.Engine.HistoryOf(0, alice.Session)
	if err != nil {
		t.Fatal(err)
	}
	var revs []int
	for _, h := range mine {
		if h.Session != alice.Session {
			t.Errorf("another session's commit in alice's: %+v", h)
		}
		revs = append(revs, h.Rev)
	}
	if !slices.Equal(revs, []int{rev + 1, rev, rev - 2, 1}) {
		t.Errorf("alice's commits: %v", revs)
	}
	if !b.HasAudit("session.commit-mode") {
		t.Error("turning auto on wasn't audited")
	}
}

// Only a session's own user sets its mode, to staged or auto, and auto needs the right to
// commit. Each refusal has the case that's taken beside it.
func TestSetCommitModeIsTheSessionsOwn(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	var ce *commit.Error
	if err := b.Engine.SetCommitMode(alice, "sometimes"); !errors.As(err, &ce) {
		t.Errorf("an unknown mode: %v", err)
	}
	noSession := testbox.Admin("alice")
	if err := b.Engine.SetCommitMode(noSession, commit.CommitAuto); !errors.As(err, &ce) {
		t.Errorf("no session: %v", err)
	}
	notHers := alice
	notHers.Session = bob.Session
	if err := b.Engine.SetCommitMode(notHers, commit.CommitAuto); !errors.As(err, &ce) {
		t.Errorf("another user's session: %v", err)
	}
	reader := alice
	reader.Perms = map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}
	if err := b.Engine.SetCommitMode(reader, commit.CommitAuto); !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
		t.Errorf("auto with no commit permission: %v", err)
	}
	if err := b.Engine.SetCommitMode(reader, commit.CommitStaged); err != nil {
		t.Errorf("staged needs no commit permission: %v", err)
	}
	if err := b.Engine.SetCommitMode(alice, commit.CommitAuto); err != nil {
		t.Errorf("the control: %v", err)
	}
	if s, _ := b.Engine.SessionInfo(bob.Session); s.CommitMode == commit.CommitAuto {
		t.Error("bob's session was changed")
	}
	if s, _ := b.Engine.SessionInfo(alice.Session); s.CommitMode != commit.CommitAuto {
		t.Errorf("alice's session: %+v", s)
	}
}

// A session's own commit reverted by its confirm timer is part of its run, not someone else's
// commit, so the session can still be undone in one step. A commit with no session at all,
// as an API token makes, is someone else's, and stops it.
func TestRollbackSessionAcrossItsOwnConfirmRevert(t *testing.T) {
	b := testbox.New(t)
	alice := b.Session("alice")
	b.Base(b.Session("root"))
	before := testbox.Dump(b.Kernel.Dump())
	start := headRev(b)
	autoOn(t, b, alice)
	setMTU(t, b, alice, 1400)
	c := b.Candidate(alice)
	b.Add(alice, c, fake.Route.Path, F{"dst": "2001:db8:3::/48", "via": "tun0"})
	b.MustApply(alice, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	b.Clock.Advance(6 * time.Minute)
	b.Engine.Tick(bg)
	h, _ := b.Engine.HistoryAt(headRev(b))
	if h.Source != store.SourceConfirmRevert {
		t.Fatalf("control: the confirm should have reverted: %+v", h)
	}
	c = b.Candidate(alice)
	b.Add(alice, c, fake.Route.Path, F{"dst": "192.0.2.128/25", "via": "tun0"})
	b.MustApply(alice, c)

	dry, err := b.Engine.RollbackSession(bg, alice, alice.Session, "", nil, true)
	if err != nil || dry.Status != commit.StatusOK || len(dry.RolledBack) != 3 || headRev(b) != start+4 {
		t.Fatalf("dry run: %v %+v, running %d", err, dry, headRev(b))
	}
	rep, err := b.Engine.RollbackSession(bg, alice, alice.Session, "", nil, false)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("rollback: %v %+v", err, rep)
	}
	if got := testbox.Dump(b.Kernel.Dump()); got != before {
		t.Errorf("the kernel isn't what ran before the session\n got %s\nwant %s", got, before)
	}
	if d, err := b.Engine.HistoryDiff(start, rep.Rev); err != nil || len(d) != 0 {
		t.Errorf("running should equal %d: %v %+v", start, err, d)
	}
	if h, _ := b.Engine.HistoryAt(rep.Rev); h.Source != store.SourceRollback || h.Message == "" {
		t.Errorf("the rollback's record: %+v", h)
	}

	// Now a run with a token's commit, with no session, in the middle.
	autoOn(t, b, alice)
	setMTU(t, b, alice, 1300)
	setMTU(t, b, testbox.Admin("token"), 1250)
	setMTU(t, b, alice, 1200)
	head := headRev(b)
	rep, err = b.Engine.RollbackSession(bg, alice, alice.Session, "", nil, false)
	if err != nil || rep.Status != commit.StatusRefused || len(rep.Problems) == 0 || rep.Problems[0].Code != "E-ROLLBACK-SESSION" {
		t.Fatalf("across a commit with no session: %v %+v", err, rep)
	}
	if headRev(b) != head || mtuOf(t, b, "wan0") != "1200" {
		t.Errorf("a refused rollback changed something: running %d, mtu %s", headRev(b), mtuOf(t, b, "wan0"))
	}
	// A session rollback needs the rollback permission, as /rollback does.
	noRollback := alice
	noRollback.Perms = map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}
	if rep, _ := b.Engine.RollbackSession(bg, noRollback, alice.Session, "", nil, true); rep.Status != commit.StatusRefused || rep.Problems[0].Code != "E-PERM" {
		t.Errorf("with no rollback permission: %+v", rep)
	}
}
