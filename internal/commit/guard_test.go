package commit_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

var bg = context.Background()

// grace is the default grace period. Tests move a fake clock past it, so nothing sleeps.
const grace = 30 * time.Second

func on(t *testing.T, b *testbox.Box, a commit.Actor) *commit.SafeStatus {
	t.Helper()
	st, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func setMTU(t *testing.T, b *testbox.Box, a commit.Actor, mtu int) {
	t.Helper()
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(mtu)})
	b.MustApply(a, c)
}

// D-02: reverts every commit since safe mode went on, not just the last. Commit 3 may
// be the cause, while lockout only shows after commit 5.
func TestSafeModeRevertsEverythingSinceTurnedOn(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	checkpoint := testbox.Dump(b.Kernel.Dump())
	st := on(t, b, a)
	if st.Checkpoint != 1 {
		t.Fatalf("checkpoint: %+v", st)
	}

	setMTU(t, b, a, 1400)
	setMTU(t, b, a, 1300)
	c := b.Candidate(a)
	b.Add(a, c, fake.Route.Path, F{"dst": "2001:DB8:2::/48", "via": "tun0"})
	b.Add(a, c, fake.Link.Path, F{"name": "extra"})
	b.MustApply(a, c)

	if st := b.Engine.SafeModeStatus(); st.Commits != 3 {
		t.Errorf("the prompt's count: %+v", st)
	}
	if testbox.Dump(b.Kernel.Dump()) == checkpoint {
		t.Fatal("control: the commits should have changed the kernel")
	}

	// Silence, past the grace period.
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)

	if got := testbox.Dump(b.Kernel.Dump()); got != checkpoint {
		t.Errorf("not back at the checkpoint\n got %s\nwant %s", got, checkpoint)
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Error("the guard should be gone after a revert")
	}
	// History is added to, not rewritten: the revert is a commit of its own.
	rev, cfg := b.Engine.Running()
	if rev != 5 {
		t.Errorf("running should be a new revision 5, is %d", rev)
	}
	h, err := b.Engine.HistoryAt(5)
	if err != nil {
		t.Fatal(err)
	}
	if h.Source != store.SourceSafeModeRevert || h.RevertTo == nil || *h.RevertTo != 1 || h.Status != store.Applied {
		t.Errorf("%+v", h)
	}
	cp, err := b.Engine.HistoryDiff(1, 5)
	if err != nil || len(cp) != 0 {
		t.Errorf("revision 5's content should equal revision 1's: %v %+v", err, cp)
	}
	_ = cfg
	if !b.HasAudit("safe-mode.reverted") {
		t.Error("the revert wasn't audited")
	}
}

func TestSafeModeWithinGraceDoesNothing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("reverted inside the grace period")
	}
	if err := b.Engine.Heartbeat(a); err != nil {
		t.Fatal(err)
	}
	// The heartbeat restarted the time, so another almost-grace is still fine.
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("a heartbeat didn't count")
	}
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("mtu: %s", got)
	}
}

// A heartbeat counts only from the owner's session: a second tab must not keep the
// guard alive, or one working path could hide a problem on another.
func TestHeartbeatFromAnotherSessionDoesNotCount(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)

	sameUserOtherTab := b.Session("alice")
	otherUser := b.Session("bob")
	for _, who := range []commit.Actor{sameUserOtherTab, otherUser, testbox.Admin("alice")} {
		b.Clock.Advance(time.Second)
		err := b.Engine.Heartbeat(who)
		var ce *commit.Error
		if !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
			t.Errorf("a heartbeat from %q should be refused: %v", who.Session, err)
		}
	}
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("reverted too soon for this test to mean anything")
	}
	// Those heartbeats bought nothing, so silence since the owner's last sign of life
	// still reverts.
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("another session's heartbeat kept the guard alive")
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
}

// One guard on the box. Another session's commit is refused, naming who and since when.
func TestAnotherSessionsCommitIsRefused(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	on(t, b, alice)
	c := b.Candidate(bob)
	b.Set(bob, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	before, head := b.Kernel.LogLen(), b.Engine.StatusNow().Head

	// A dry run has to say the same as the commit (R-05).
	for _, dry := range []bool{true, false} {
		rep := b.Commit(bob, c, func(r *commit.Request) { r.DryRun = dry })
		if rep.Status != commit.StatusRefused {
			t.Fatalf("dry=%v: %s", dry, rep.Status)
		}
		msg := rep.Problems[0].Message
		if !strings.Contains(msg, "alice") || !strings.Contains(msg, "2026-01-02T03:04:05Z") {
			t.Errorf("the refusal should say who and since when: %s", msg)
		}
	}
	// So is the same user in another session, and a rollback.
	tab := b.Session("alice")
	c2 := b.Candidate(tab)
	b.Set(tab, c2, fake.Link.Path, "wan0", F{"alias": "from-a-tab"})
	if rep := b.Commit(tab, c2); rep.Status != commit.StatusRefused {
		t.Errorf("another session of the same user: %s", rep.Status)
	}
	if rep, err := b.Engine.Rollback(bg, bob, 0, "", nil, false); err != nil || rep.Status != commit.StatusRefused {
		t.Errorf("a rollback: %v %+v", err, rep)
	}
	if b.Kernel.LogLen() != before || b.Engine.StatusNow().Head != head {
		t.Error("a refused commit changed something")
	}
	if _, err := b.Engine.SafeModeOn(bg, bob, commit.SafeModeOptions{}); err == nil {
		t.Error("a second guard was allowed")
	}
	// Positive control: the owner's commit is fine on the same path.
	setMTU(t, b, alice, 1400)
	// And the owner turning it off opens things up for others.
	if err := b.Engine.SafeModeOff(bg, alice); err != nil {
		t.Fatal(err)
	}
	if rep := b.Commit(tab, c2); rep.Status != commit.StatusApplied {
		t.Errorf("after off: %s %+v", rep.Status, rep.Problems)
	}
}

func TestSafeModeOffKeepsEverything(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	other := b.Session("bob")
	if err := b.Engine.SafeModeOff(bg, other); err == nil {
		t.Error("someone else turned the guard off")
	}
	if err := b.Engine.SafeModeOff(bg, a); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("mtu: %s", got)
	}
	if rev, _ := b.Engine.Running(); rev != 2 {
		t.Errorf("no new commit expected: %d", rev)
	}
	if !b.HasAudit("safe-mode.off") {
		t.Error("not audited")
	}
}

func TestSafeModeDiscard(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	setMTU(t, b, a, 1300)
	if _, err := b.Engine.SafeModeDiscard(bg, b.Session("bob")); err == nil {
		t.Error("someone else discarded")
	}
	rep, err := b.Engine.SafeModeDiscard(bg, a)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Error("guard should be gone")
	}
}

func TestTakeoverMovesOwnershipAndIsLogged(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	on(t, b, alice)
	setMTU(t, b, alice, 1400)

	noPerm := bob
	noPerm.Perms = map[commit.Perm]bool{commit.PermRead: true}
	if _, err := b.Engine.SafeModeTakeover(bg, noPerm); err == nil {
		t.Fatal("takeover without the permission")
	}
	st, err := b.Engine.SafeModeTakeover(bg, bob)
	if err != nil {
		t.Fatal(err)
	}
	if st.Owner != "bob" || st.Checkpoint != 1 {
		t.Fatalf("the owner should move and the checkpoint stay: %+v", st)
	}
	var found bool
	for _, e := range b.Audit() {
		if e.Event == "safe-mode.takeover" {
			found = true
			if !strings.Contains(e.Old, "alice") || !strings.Contains(e.New, "bob") || e.User != "bob" {
				t.Errorf("the log should name both: %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("takeover wasn't logged")
	}

	// The old owner has lost it: a commit, a heartbeat and an off are all refused.
	c := b.Candidate(alice)
	b.Set(alice, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	if rep := b.Commit(alice, c); rep.Status != commit.StatusRefused {
		t.Errorf("the old owner's commit: %s", rep.Status)
	}
	if err := b.Engine.Heartbeat(alice); err == nil {
		t.Error("the old owner's heartbeat counted")
	}
	if err := b.Engine.SafeModeOff(bg, alice); err == nil {
		t.Error("the old owner turned it off")
	}
	// The new owner's session is what keeps it alive now.
	b.Clock.Advance(grace / 2)
	if err := b.Engine.Heartbeat(bob); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(grace / 2)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the new owner's heartbeat didn't count")
	}
	// Losing the new owner still reverts everything, including the old owner's commit.
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
}

func TestAttachedConnectionHoldsTheGuard(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	if _, err := b.Engine.Attach(b.Session("bob")); err == nil {
		t.Fatal("someone else attached to the guard")
	}
	release, err := b.Engine.Attach(a)
	if err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("an open connection should hold the guard")
	}
	release() // sshd closed it, or the WebSocket heartbeat died
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the grace period starts when the connection closes")
	}
	b.Clock.Advance(2 * time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("a closed connection should revert after the grace period")
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
}

func TestEndingTheSessionStartsTheGrace(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Clock.Advance(10 * time.Second)
	if err := b.Engine.EndSession(a); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(grace - time.Second)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the grace period is from when the session ended")
	}
	b.Clock.Advance(2 * time.Second)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
}

func TestSafeModeTimerFiresEvenWithHeartbeats(t *testing.T) {
	// A serial console can't detect a pulled cable, so it runs on a timer.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{Timeout: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	setMTU(t, b, a, 1400)
	release, err := b.Engine.Attach(a)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	b.Clock.Advance(4 * time.Minute)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("the timer fired early")
	}
	b.Clock.Advance(time.Minute)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("the timer didn't fire")
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
}

// T-SAFE-3, in process. test/crash does it with a real killed process.
func TestPowerLossWithSafeModeResolvesToCheckpoint(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	setMTU(t, b, a, 1300)
	before := b.Kernel.LogLen()
	res := b.PowerCycle()
	if res.Resolved != "safe-mode-reverted" {
		t.Fatalf("%+v", res)
	}
	_ = before
	// The new kernel started empty, so its log is everything since power came back.
	// Nothing from an unconfirmed commit may be in it, even for a moment.
	for _, e := range b.Kernel.Log() {
		if e.Attrs["mtu"] == "1400" || e.Attrs["mtu"] == "1300" {
			t.Errorf("boot applied a reverted value: %+v", e)
		}
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Error("the guard should be cleared")
	}
	if h, err := b.Engine.HistoryAt(4); err != nil || h.Source != store.SourceSafeModeRevert {
		t.Errorf("%v %+v", err, h)
	}
}

// A-4318: a pending confirm says how many whole seconds are left, rounded down, on the clock its revert runs on, so a
// client's countdown never says more time than there is: a minute's confirm says 60, then 59 half a second later,
// 30 at 30.1 s left, and 0 once it is due; a wall clock stepped forward meanwhile does not change it (the revert is
// judged on the elapsed clock).
func TestConfirmSaysSecondsLeft(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = time.Minute })
	left := func() int64 {
		st := b.Engine.ConfirmStatusNow()
		if st == nil {
			t.Fatal("no confirm pending")
		}
		return st.Left
	}
	if got := left(); got != 60 {
		t.Errorf("at once: %d left, want 60", got)
	}
	b.Clock.Advance(500 * time.Millisecond)
	if got := left(); got != 59 {
		t.Errorf("after 0.5 s: %d left, want 59 (rounded down)", got)
	}
	b.Clock.Step(10 * time.Minute)
	b.Clock.Advance(29400 * time.Millisecond)
	if got := left(); got != 30 {
		t.Errorf("30.1 s left, the wall clock stepped 10 m: %d, want 30", got)
	}
	b.Clock.Advance(31 * time.Second)
	if got := left(); got != 0 {
		t.Errorf("past the deadline: %d, want 0", got)
	}
}

// T-SAFE-7: rehearsed, not assumed.
func TestConfirmExpiresAndReverts(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	want := testbox.Dump(b.Kernel.Dump())
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Fatalf("control: it should apply straight away: %s", got)
	}
	st := b.Engine.ConfirmStatusNow()
	if st == nil || st.Rev != 2 || st.Previous != 1 {
		t.Fatalf("%+v", st)
	}

	b.Clock.Advance(4 * time.Minute)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Fatalf("reverted early: %s", got)
	}
	b.Clock.Advance(time.Minute + time.Second)
	b.Engine.Tick(bg)

	if got := testbox.Dump(b.Kernel.Dump()); got != want {
		t.Errorf("not reverted\n got %s\nwant %s", got, want)
	}
	if b.Engine.ConfirmStatusNow() != nil {
		t.Error("the timer should be gone")
	}
	h, err := b.Engine.HistoryAt(3)
	if err != nil {
		t.Fatal(err)
	}
	if h.Source != store.SourceConfirmRevert || h.RevertTo == nil || *h.RevertTo != 1 {
		t.Errorf("%+v", h)
	}
	if !b.HasAudit("commit.confirm-expired") {
		t.Error("not audited")
	}
}

func TestConfirmInTimeKeepsIt(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })

	if err := b.Engine.Confirm(bg, b.Session("bob")); err == nil {
		t.Error("another user confirmed")
	}
	// The same user from a new session can: the old session may be what just broke.
	if err := b.Engine.Confirm(bg, b.Session("alice")); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("mtu: %s", got)
	}
	if err := b.Engine.Confirm(bg, a); err == nil {
		t.Error("nothing should be waiting now")
	}
	if !b.HasAudit("commit.confirm") {
		t.Error("not audited")
	}
}

func TestConfirmHoldsOffOtherCommits(t *testing.T) {
	// Reverting a confirm across a newer commit would be unsafe, so there can't be one.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	c2 := b.Candidate(a)
	b.Set(a, c2, fake.Link.Path, "wan0", F{"alias": "x"})
	rep := b.Commit(a, c2)
	if rep.Status != commit.StatusRefused || !strings.Contains(rep.Problems[0].Message, "confirm") {
		t.Fatalf("%s %+v", rep.Status, rep.Problems)
	}
	if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{}); err == nil {
		t.Error("safe mode went on over a pending confirm")
	}
	if err := b.Engine.Confirm(bg, a); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c2)
}

func TestConfirmInsideSafeMode(t *testing.T) {
	// It works with or without safe mode, and reverts only that one commit.
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = time.Minute })
	if err := b.Engine.Heartbeat(a); err != nil {
		t.Fatal(err)
	}
	release, err := b.Engine.Attach(a)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	b.Clock.Advance(2 * time.Minute)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Errorf("the confirm should revert only its own commit: %s", got)
	}
	if b.Engine.SafeModeStatus() == nil {
		t.Error("safe mode should still be on")
	}
}

func TestCrashWithConfirmPendingRevertsAtBoot(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 20 * time.Minute })
	res := b.Restart()
	if res.Resolved != "confirm-reverted" {
		t.Fatalf("%+v", res)
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
	if b.Engine.ConfirmStatusNow() != nil {
		t.Error("the timer should be gone")
	}
}

// A revert that fails retries with a full, non-differential apply.
func TestRevertRetriesWithAFullApply(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	// One failure: the differential revert fails, and the full retry gets through.
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0", Op: "update", Times: 1})
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
	if !b.HasAudit("restore.retry-full") {
		t.Error("the retry wasn't logged")
	}
	if len(b.Engine.Alarms()) != 0 {
		t.Errorf("no alarm expected: %+v", b.Engine.Alarms())
	}
}

// If that fails too, the failsafe loads, an alarm is raised, and it stays there.
func TestRevertFailingTwiceGoesToFailsafe(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0"})
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	alarms := b.Engine.Alarms()
	if len(alarms) != 1 || alarms[0].Kind != "failsafe" {
		t.Fatalf("%+v", alarms)
	}
	h, err := b.Engine.History(1)
	if err != nil {
		t.Fatal(err)
	}
	if h[0].Status != store.Failed || h[0].Source != store.SourceSafeModeRevert {
		t.Errorf("%+v", h[0])
	}
	if !b.HasAudit("alarm.raised") {
		t.Error("not audited")
	}
	// It stays there, and nothing retries by itself.
	st := b.Engine.SafeModeStatus()
	if st == nil || !st.RevertFailed {
		t.Fatalf("the guard should stay, marked as failed: %+v", st)
	}
	head := b.Engine.StatusNow().Head
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.StatusNow().Head != head {
		t.Error("it should stay there, not keep retrying")
	}
	// It doesn't hold anyone back: an operator's commit is the way out.
	other := b.Session("bob")
	c := b.Candidate(other)
	b.Set(other, c, fake.Daemon.Path, "", F{"timeout": "1m"})
	b.MustApply(other, c)
	if len(b.Engine.Alarms()) != 0 {
		t.Errorf("%+v", b.Engine.Alarms())
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Error("that commit ends the failed guard")
	}
}

// A failed revert at boot must not go on to apply the very revision it was undoing, and
// the guard must stay for the next boot to try again.
func TestRevertFailingAtBootDoesNotApplyWhatItWasUndoing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0"})
	before := b.Kernel.LogLen()
	res := b.Start()
	if res.Resolved != "revert-failed" {
		t.Fatalf("%+v", res)
	}
	for _, e := range b.Kernel.Log()[before:] {
		if e.Attrs["mtu"] == "1400" {
			t.Errorf("boot applied what it was meant to undo: %+v", e)
		}
	}
	if st := b.Engine.SafeModeStatus(); st == nil || !st.RevertFailed || st.Checkpoint != 1 {
		t.Fatalf("the guard should stay: %+v", st)
	}
	if alarms := b.Engine.Alarms(); len(alarms) == 0 || alarms[0].Kind != "failsafe" {
		t.Errorf("%+v", alarms)
	}
	// The cause goes away, and the next boot gets it right.
	b.Kernel.ClearFaults()
	res = b.Restart()
	if res.Resolved != "safe-mode-reverted" {
		t.Fatalf("%+v", res)
	}
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("mtu: %s", got)
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Error("the guard should be gone now")
	}
	if len(b.Engine.Alarms()) != 0 {
		t.Errorf("%+v", b.Engine.Alarms())
	}
}

// T-SAFE-6: managed state isn't reverted.
func TestManagedStateIsNotReverted(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Grant.Path, F{"name": "g", "owner": "vpn", "tunnel": "tun0", "fields": []any{"address"}})
	b.MustApply(a, c)
	owner := commit.Actor{User: "vpn", Via: "api", Owner: "vpn", Perms: commit.AllPerms()}
	if _, err := b.Engine.ManagedWrite(bg, owner, fake.Tunnel.Path, "tun0", F{"address": "2001:DB8::5/64"}); err != nil {
		t.Fatal(err)
	}
	on(t, b, a)
	setMTU(t, b, a, 1400)
	if _, err := b.Engine.ManagedWrite(bg, owner, fake.Tunnel.Path, "tun0", F{"address": "2001:DB8::6/64"}); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Fatalf("control: the commit should have reverted: %s", got)
	}
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Attrs["address"] != "2001:db8::6/64" {
		t.Errorf("safe mode reverted managed state: %+v", o.Attrs)
	}
	_ = ids
}

func TestAuditChainOverGuardEvents(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	events := []string{}
	for _, e := range b.Audit() {
		events = append(events, e.Event)
	}
	for _, want := range []string{"session.start", "candidate.create", "candidate.set", "commit.start", "commit.record", "commit.applied", "safe-mode.on", "safe-mode.reverted"} {
		if !slices.Contains(events, want) {
			t.Errorf("%s isn't in the audit log: %v", want, events)
		}
	}
	res, err := b.Engine.CheckIntegrity()
	if err != nil || !res.OK() {
		t.Fatalf("%v %+v", err, res)
	}
}

// An apply that runs out of time must still get a revert, with time of its own.
func TestApplyTimeoutStillReverts(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.ApplyTimeout = 300 * time.Millisecond })
	a := b.Session("alice")
	b.Base(a)
	want := testbox.Dump(b.Kernel.Dump())
	var once bool
	b.Kernel.Gate = func(op, key string) {
		if !once {
			once = true
			time.Sleep(500 * time.Millisecond) // past the deadline, once
		}
	}
	defer func() { b.Kernel.Gate = nil }()
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Add(a, c, fake.Link.Path, F{"name": "second"}) // a later op, which finds the time gone
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusReverted {
		t.Fatalf("a timeout should revert, not go to failsafe: %s %+v", rep.Status, rep.Failed)
	}
	if got := testbox.Dump(b.Kernel.Dump()); got != want {
		t.Errorf("not restored\n got %s\nwant %s", got, want)
	}
	if alarms := b.Engine.Alarms(); len(alarms) != 0 {
		t.Errorf("no alarm expected: %+v", alarms)
	}
}

// A confirm timer that started before the apply would give a slow commit no window.
func TestConfirmTimeStartsWhenTheCommitIsInEffect(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	var once bool
	b.Kernel.Gate = func(op, key string) {
		if !once {
			once = true
			b.Clock.Advance(10 * time.Minute) // an apply far longer than the timer
		}
	}
	defer func() { b.Kernel.Gate = nil }()
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Fatalf("reverted with no window to confirm: %s", got)
	}
	b.Clock.Advance(4 * time.Minute)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Fatalf("reverted early: %s", got)
	}
	b.Clock.Advance(2 * time.Minute)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Fatalf("the timer should still fire: %s", got)
	}
}

func TestAStaleAttachCantTakeFromANewOne(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	stale, err := b.Engine.Attach(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Engine.SafeModeOff(bg, a); err != nil {
		t.Fatal(err)
	}
	on(t, b, a) // same session, same checkpoint
	release, err := b.Engine.Attach(a)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	stale() // the old connection finally closes
	b.Clock.Advance(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("a stale connection closing reverted a healthy session")
	}
}
