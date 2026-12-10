package update

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

// A slot is the offset into every interval: the same instant each day for one box.
func TestSlots(t *testing.T) {
	iv, off := 24*time.Hour, 5*time.Hour+30*time.Minute+7*time.Second
	next := NextSlot(t0, iv, off) // t0 is 12:00, the slot is at 05:30:07
	if want := time.Date(2026, 11, 16, 5, 30, 7, 0, time.UTC); !next.Equal(want) {
		t.Errorf("next slot %v, want %v", next, want)
	}
	// Exactly on the slot: it belongs to the slot that begins there, and the next is a day on.
	on := time.Date(2026, 11, 16, 5, 30, 7, 0, time.UTC)
	if got := NextSlot(on, iv, off); !got.Equal(on.Add(iv)) {
		t.Errorf("next slot from the slot's own instant %v, want %v", got, on.Add(iv))
	}
	if SlotIndex(on, iv, off) == SlotIndex(on.Add(-time.Second), iv, off) {
		t.Error("the second before a slot is in the same slot as its first instant")
	}
	// Before 1970 and with a non-day interval, the floor is a floor.
	if SlotIndex(time.Unix(-1, 0), 90*time.Minute, 0) != -1 {
		t.Error("an instant before the epoch is in slot -1")
	}
}

func TestPickOffsetIsInsideTheInterval(t *testing.T) {
	iv := 6 * time.Hour
	for _, r := range []int64{0, 1, 21599} {
		got := PickOffset(func(n int64) int64 { return r % n }, iv)
		if got < 0 || got >= iv {
			t.Errorf("offset %v outside [0, %v)", got, iv)
		}
	}
	if got := PickOffset(func(n int64) int64 { return n - 1 }, iv); got != iv-time.Second {
		t.Errorf("the largest offset is %v, want %v", got, iv-time.Second)
	}
	if PickOffset(func(n int64) int64 { return 0 }, 0) != 0 {
		t.Error("a zero interval picks a nonzero offset")
	}
}

func TestRetryDelayDoublesAndStopsAtTheInterval(t *testing.T) {
	iv := 24 * time.Hour
	want := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	for i, w := range want {
		if got := RetryDelay(i+1, iv); got != w {
			t.Errorf("after %d failures: %v, want %v", i+1, got, w)
		}
	}
	// An interval shorter than the first retry caps it.
	if got := RetryDelay(1, time.Hour); got != 15*time.Minute {
		t.Errorf("1h interval, first failure: %v", got)
	}
	if got := RetryDelay(3, 30*time.Minute); got != 30*time.Minute {
		t.Errorf("30m interval caps the retry: %v", got)
	}
	if got := RetryDelay(1000, iv); got != iv {
		t.Errorf("many failures overflowed to %v", got)
	}
}

func TestCatchupDelayIsOneToTenMinutes(t *testing.T) {
	if got := CatchupDelay(func(n int64) int64 { return 0 }); got != time.Minute {
		t.Errorf("lowest %v", got)
	}
	if got := CatchupDelay(func(n int64) int64 { return n - 1 }); got != 10*time.Minute {
		t.Errorf("highest %v", got)
	}
}

func TestDecide(t *testing.T) {
	iv, off := 24*time.Hour, 3*time.Hour // slots at 03:00 UTC
	last := time.Date(2026, 11, 15, 3, 0, 5, 0, time.UTC)
	base := Input{Now: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC), Mono: 10 * time.Hour, LastAttempt: last, LastMono: 0, HaveMono: true,
		Interval: iv, Offset: off}
	for _, c := range []struct {
		name string
		mod  func(*Input)
		run  bool
		why  string
		rst  bool
	}{
		{"mid-slot: nothing due (control for the slot case)", func(in *Input) {}, false, "", false},
		{"the next slot has begun", func(in *Input) { in.Now = time.Date(2026, 11, 16, 3, 0, 0, 0, time.UTC); in.Mono = 24 * time.Hour }, true, "slot", false},
		{"one second before the slot", func(in *Input) { in.Now = time.Date(2026, 11, 16, 2, 59, 59, 0, time.UTC); in.Mono = 24 * time.Hour }, false, "", false},
		{"a retry is due", func(in *Input) { in.RetryAt = in.Now.Add(-time.Second) }, true, "retry", false},
		{"a retry is not due yet", func(in *Input) { in.RetryAt = in.Now.Add(time.Second) }, false, "", false},
		{"the catch-up is due", func(in *Input) { in.CatchupAt = in.Now }, true, "catch-up", false},
		{"the catch-up is not due yet", func(in *Input) { in.CatchupAt = in.Now.Add(time.Minute) }, false, "", false},
		{"no check has been made and none is scheduled", func(in *Input) { in.LastAttempt = time.Time{} }, false, "", false},
		// The monotonic gap holds whatever the wall clock says.
		{"a slot, but the last check was 4 minutes ago", func(in *Input) {
			in.Now = time.Date(2026, 11, 16, 3, 0, 0, 0, time.UTC)
			in.Mono, in.LastMono = 100*time.Minute, 100*time.Minute-4*time.Minute
		}, false, "", false},
		{"a slot, and the last check was exactly 5 minutes ago", func(in *Input) {
			in.Now = time.Date(2026, 11, 16, 3, 0, 0, 0, time.UTC)
			in.Mono, in.LastMono = 100*time.Minute, 95*time.Minute
		}, true, "slot", false},
		{"a retry due inside the gap waits", func(in *Input) {
			in.RetryAt = in.Now.Add(-time.Second)
			in.Mono, in.LastMono = time.Minute, 0
		}, false, "", false},
		// The wall clock jumped back a year: no storm of checks, and the next slot is from here.
		{"the wall clock went back", func(in *Input) { in.Now = last.AddDate(-1, 0, 0) }, false, "", true},
		// The wall clock jumped forward a month: one check, not thirty.
		{"the wall clock went forward a month", func(in *Input) { in.Now = last.AddDate(0, 1, 0); in.Mono = 11 * time.Hour }, true, "slot", false},
	} {
		in := base
		c.mod(&in)
		got := Decide(in)
		if got.Run != c.run || got.Why != c.why || got.ResetLast != c.rst {
			t.Errorf("%s: %+v, want run=%v why=%q reset=%v", c.name, got, c.run, c.why, c.rst)
		}
	}
	// After a backward jump the caller resets LastAttempt to Now; the next slot is then judged from
	// there, and a check is not due until that slot, not until the old wall time comes round.
	in := base
	in.Now = last.AddDate(-1, 0, 0)
	in.LastAttempt = in.Now
	if Decide(in).Run {
		t.Error("a check is due the moment after the reset")
	}
	in.Now = NextSlot(in.Now, iv, off)
	in.Mono += 24 * time.Hour
	if d := Decide(in); !d.Run || d.Why != "slot" {
		t.Errorf("the next slot after the reset: %+v", d)
	}
}

// Two boxes with different offsets check at different times; the same box does not move.
func TestOffsetsSpreadBoxes(t *testing.T) {
	iv := 24 * time.Hour
	a := PickOffset(func(n int64) int64 { return 3600 }, iv)
	b := PickOffset(func(n int64) int64 { return 7200 }, iv)
	if NextSlot(t0, iv, a).Equal(NextSlot(t0, iv, b)) {
		t.Error("two boxes with different offsets would check at the same time")
	}
	if !NextSlot(t0, iv, a).Equal(NextSlot(t0.Add(time.Hour), iv, a)) && t0.Add(time.Hour).Before(NextSlot(t0, iv, a)) {
		t.Error("one box's slot moved within one interval")
	}
}
