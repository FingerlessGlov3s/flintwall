package login

import (
	"testing"
	"time"
)

// A-3610: a lockout and the failures that led to it are judged by the boot clock within one boot, so a step of
// the wall clock (the first sync of a clock that was wrong) neither ends a lockout nor lengthens it, and by the
// wall clock after a reboot. Each case runs from an IPv4 and an IPv6 source. The controls: the same lockout
// ends after the real duration, and is still there before it.
func lockAlice(t *testing.T, f *fixture, src string) {
	t.Helper()
	for i := 0; i < 3; i++ {
		if err := f.try("alice", "wrong", src, "ssh"); !refused(err) {
			t.Fatal(err)
		}
	}
	if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
		t.Fatal("control: three failures did not lock")
	}
}

func TestLockoutIgnoresAWallClockStep(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		for _, step := range []time.Duration{2 * time.Hour, -2 * time.Hour} {
			f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
			lockAlice(t, f, src)
			f.now = f.now.Add(5 * time.Minute) // time passes, both clocks
			f.stepWall(step)
			if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
				t.Errorf("%s, step %v: the lockout ended with the wall clock", src, step)
			}
			// 5 minutes in, 15 in all: still locked at 14 minutes, free after 16.
			f.now = f.now.Add(9*time.Minute)
			if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
				t.Errorf("%s, step %v: control: locked at 14 minutes of the 15", src, step)
			}
			f.now = f.now.Add(2*time.Minute)
			if err := f.try("alice", f.pw, src, "ssh"); err != nil {
				t.Errorf("%s, step %v: the lockout was lengthened by the wall clock: %v", src, step, err)
			}
		}
	}
}

// The failures' window is judged the same way: two failures, a step forward past the window, and one more
// failure still make three inside it (an attacker gains no pause from the step); and a step back does not make
// old failures count for ever.
func TestFailureWindowIgnoresAWallClockStep(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		f := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		f.try("alice", "wrong", src, "ssh")
		f.try("alice", "wrong", src, "ssh")
		f.stepWall(3 * time.Hour)
		f.try("alice", "wrong", src, "ssh")
		if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
			t.Errorf("%s: a step forward emptied the failure window", src)
		}
		// Control: real time past the window does empty it.
		g := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		g.try("alice", "wrong", src, "ssh")
		g.try("alice", "wrong", src, "ssh")
		g.now = g.now.Add(2 * time.Minute)
		g.try("alice", "wrong", src, "ssh")
		if err := g.try("alice", g.pw, src, "ssh"); err != nil {
			t.Errorf("%s: control: failures older than the window counted: %v", src, err)
		}
		// A step back does not keep an old failure inside the window.
		h := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		h.try("alice", "wrong", src, "ssh")
		h.try("alice", "wrong", src, "ssh")
		h.now = h.now.Add(2*time.Minute)
		h.stepWall(-3 * time.Hour)
		h.try("alice", "wrong", src, "ssh")
		if err := h.try("alice", h.pw, src, "ssh"); err != nil {
			t.Errorf("%s: a step back kept old failures in the window: %v", src, err)
		}
	}
}

// The second factor's lockout is the same lockout, and is judged the same way.
func TestSecondFactorLockoutIgnoresAWallClockStep(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		for i := 0; i < 3; i++ {
			f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now)
		}
		if !f.cache.SecondFactorLocked("alice", src, "ssh", f.now) {
			t.Fatalf("%s: control: not locked", src)
		}
		f.stepWall(2 * time.Hour)
		if !f.cache.SecondFactorLocked("alice", src, "ssh", f.now) {
			t.Errorf("%s: the second factor's lockout ended with the wall clock", src)
		}
		f.now = f.now.Add(16*time.Minute)
		if f.cache.SecondFactorLocked("alice", src, "ssh", f.now) {
			t.Errorf("%s: control: still locked after the duration", src)
		}
	}
}

// After a reboot the wall clock decides: the boot clock of another boot means nothing. A lockout set in the
// last boot holds for what the wall clock says is left, and ends when it says so; a wall step after the reboot
// counts (there is nothing else to count by). Control: the same lockout in the same boot does not follow a step.
func TestLockoutAfterARebootFollowsTheWallClock(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		lockAlice(t, f, src)
		f.now = f.now.Add(5 * time.Minute)
		f.reboot()
		if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
			t.Errorf("%s: a reboot ended the lockout", src)
		}
		f.now = f.now.Add(11 * time.Minute) // 16 minutes by the wall clock
		if err := f.try("alice", f.pw, src, "ssh"); err != nil {
			t.Errorf("%s: after the reboot the wall clock's 16 minutes did not end it: %v", src, err)
		}
		// A step forward after the reboot ends a lockout set before it: the wall clock is all there is.
		g := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
		lockAlice(t, g, src)
		g.reboot()
		g.stepWall(time.Hour)
		if err := g.try("alice", g.pw, src, "ssh"); err != nil {
			t.Errorf("%s: after a reboot the wall clock was not what decided: %v", src, err)
		}
	}
}

// A state file an older release wrote has no boot stamps: the wall clock decides, as it did. And what is
// written now carries the boot id and clock beside each time.
func TestLockoutStateCarriesTheBootClock(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
	src := "2001:db8:1::10"
	f.try("alice", "wrong", src, "ssh")
	st, _ := ReadState(f.dir)
	if len(st.FailuresBoot) != 1 {
		t.Fatalf("the failure carries no boot stamp: %+v", st)
	}
	f.try("alice", "wrong", src, "ssh")
	f.try("alice", "wrong", src, "ssh")
	st, _ = ReadState(f.dir)
	if len(st.Locked) != 1 || len(st.LockedBoot) != 1 {
		t.Fatalf("the lockout carries no boot stamp: %+v", st)
	}
	for _, b := range st.LockedBoot {
		if b.ID != "boot-1" || b.Clock != 3600+15*60 {
			t.Errorf("the lockout's boot stamp: %+v", b)
		}
	}
	// An older release's file: drop the stamps, step the wall clock forward past the lockout.
	if err := UpdateState(f.dir, func(s *State) error { s.LockedBoot, s.FailuresBoot = nil, nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
		t.Fatalf("control: the unstamped lockout does not hold: %v", err)
	}
	f.stepWall(time.Hour)
	if err := f.try("alice", f.pw, src, "ssh"); err != nil {
		t.Errorf("an unstamped lockout was not judged by the wall clock: %v", err)
	}
	// And the unlock action clears the stamps with the lockout.
	lockAlice(t, f, "192.0.2.77")
	UpdateState(f.dir, func(s *State) error { s.Unlock("alice"); return nil })
	st, _ = ReadState(f.dir)
	if len(st.Locked) != 0 || len(st.LockedBoot) != 0 || len(st.FailuresBoot) != 0 {
		t.Errorf("unlock left stamps: %+v", st)
	}
}
