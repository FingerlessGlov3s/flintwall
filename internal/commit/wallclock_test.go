package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2931: a confirm timer runs on time passed, not the wall clock. The clock set back an
// hour does not hold off the revert of a five-minute confirm; set forward an hour, it does not
// revert one with time left. Each half has its control: before five minutes pass nothing reverts,
// and after them it does. Expected times are the confirm's own length.
func TestConfirmTimerIgnoresAClockStep(t *testing.T) {
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		b := testbox.New(t)
		a := b.Session("alice")
		b.Base(a)
		c := b.Candidate(a)
		b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
		b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
		before := b.Engine.ConfirmStatusNow().Deadline

		b.Clock.Step(step)
		b.Clock.Advance(4 * time.Minute)
		b.Engine.Tick(bg)
		if got := mtuOf(t, b, "wan0"); got != "1400" {
			t.Fatalf("clock stepped %v: reverted after four of five minutes", step)
		}
		// What status shows follows the clock the revert runs on: a minute from now.
		if st := b.Engine.ConfirmStatusNow(); st == nil || !st.Deadline.Equal(b.Clock.Now().Add(time.Minute)) {
			t.Errorf("clock stepped %v: status deadline %v, want %v (was %v)", step, st, b.Clock.Now().Add(time.Minute), before)
		}
		b.Clock.Advance(time.Minute + time.Second)
		b.Engine.Tick(bg)
		if got := mtuOf(t, b, "wan0"); got != "1500" {
			t.Errorf("clock stepped %v: not reverted after five minutes passed: mtu %s", step, got)
		}
	}
}

// Safe mode's timeout too: stepped back, it still reverts when the timeout has passed; stepped
// forward, it doesn't revert early. An attached connection keeps the session alive throughout, so
// only the timer can revert; a heartbeat after the step starts the timer again, on time passed.
func TestSafeModeTimeoutIgnoresAClockStep(t *testing.T) {
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		b := testbox.New(t)
		a := b.Session("alice")
		b.Base(a)
		if _, err := b.Engine.SafeModeOn(bg, a, commit.SafeModeOptions{Timeout: 10 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		release, err := b.Engine.Attach(a)
		if err != nil {
			t.Fatal(err)
		}
		setMTU(t, b, a, 1400)
		b.Clock.Step(step)
		b.Clock.Advance(9 * time.Minute)
		b.Engine.Tick(bg)
		if b.Engine.SafeModeStatus() == nil {
			t.Fatalf("clock stepped %v: reverted after nine of ten minutes", step)
		}
		if err := b.Engine.Heartbeat(a); err != nil {
			t.Fatal(err)
		}
		if st := b.Engine.SafeModeStatus(); st.Deadline == nil || !st.Deadline.Equal(b.Clock.Now().UTC().Add(10*time.Minute)) {
			t.Errorf("clock stepped %v: deadline after a heartbeat %v, want %v", step, st.Deadline, b.Clock.Now().UTC().Add(10*time.Minute))
		}
		b.Clock.Advance(9 * time.Minute)
		b.Engine.Tick(bg)
		if b.Engine.SafeModeStatus() == nil {
			t.Fatalf("clock stepped %v: the heartbeat didn't restart the timer", step)
		}
		b.Clock.Advance(time.Minute + time.Second)
		b.Engine.Tick(bg)
		if b.Engine.SafeModeStatus() != nil {
			t.Errorf("clock stepped %v: the timer never ran out", step)
		}
		if got := mtuOf(t, b, "wan0"); got != "1500" {
			t.Errorf("clock stepped %v: mtu %s, want the checkpoint's 1500", step, got)
		}
		release()
	}
}

// Safe mode's lost-session grace, the same: a step forward is not silence.
func TestSafeModeGraceIgnoresAClockStep(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	on(t, b, a)
	setMTU(t, b, a, 1400)
	b.Clock.Step(time.Hour)
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("a clock stepped forward was taken as a lost session")
	}
	b.Clock.Advance(grace + time.Second) // control: real silence
	b.Engine.Tick(bg)
	if b.Engine.SafeModeStatus() != nil {
		t.Error("control: silence past the grace didn't revert")
	}
}

// A candidate's idle time is time passed, too: a clock stepped forward past the retention (a box
// that started at its build date and then synced) expires nothing. The control is time passing
// beyond it, which does; and a candidate read back after a restart keeps its age.
func TestCandidateExpiryIgnoresAClockStep(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	count := func() int { return len(b.Engine.Candidates(a)) }
	if count() != 1 {
		t.Fatalf("%d candidates", count())
	}
	b.Clock.Step(30 * 24 * time.Hour)
	b.Engine.Tick(bg)
	if count() != 1 {
		t.Fatal("a clock stepped forward expired the candidate")
	}
	b.Clock.Advance(6 * 24 * time.Hour)
	b.Engine.Tick(bg)
	if count() != 1 {
		t.Fatal("expired before the week passed")
	}
	b.Clock.Advance(24*time.Hour + time.Minute)
	b.Engine.Tick(bg)
	if count() != 0 {
		t.Error("control: idle past the retention, and still kept")
	}

	// Read back from disk: its age by the wall clock, then time passed.
	c = b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	b.Clock.Advance(6 * 24 * time.Hour)
	b.Restart()
	a = b.Session("alice")
	b.Engine.Tick(bg)
	if count() != 1 {
		t.Fatal("expired at a restart, short of the retention")
	}
	b.Clock.Advance(24*time.Hour + time.Minute)
	b.Engine.Tick(bg)
	if count() != 0 {
		t.Error("after a restart, its age was forgotten: still kept past the retention")
	}
}
