package snapshot

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"before-upgrade", "x", "2026-01-02", strings.Repeat("a", 64), "my.snap_1"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a@b", "a/b", "fw-hourly-x", "update-1", "pre-1.0", strings.Repeat("a", 65), "a b", "a,b", "a#b"} {
		err := ValidName(bad)
		if err == nil || !strings.Contains(err.Error(), "E-SNAP-1") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestScheduledNameAndSlot(t *testing.T) {
	lon, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Skip("no zone database")
	}
	at := time.Date(2026, 7, 1, 23, 0, 0, 0, time.UTC) // 00:00 BST on the 2nd
	if got := ScheduledName(Daily, at); got != "fw-daily-20260701T2300Z" {
		t.Errorf("%s", got)
	}
	for _, c := range []struct {
		t    time.Time
		want string
	}{
		{time.Date(2026, 7, 1, 23, 0, 0, 0, time.UTC), Daily},    // midnight in London, a Thursday
		{time.Date(2026, 7, 31, 23, 0, 0, 0, time.UTC), Monthly}, // the 1st of August in London
		{time.Date(2026, 7, 4, 23, 0, 0, 0, time.UTC), Weekly},   // Sunday the 5th in London
		{time.Date(2026, 7, 1, 22, 0, 0, 0, time.UTC), Hourly},
		{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Monthly}, // GMT
	} {
		if got := SlotPeriod(c.t, lon); got != c.want {
			t.Errorf("%v: %s, want %s", c.t, got, c.want)
		}
	}
}

// hourly makes the schedule's snapshots for a year of hours, as the schedule names and marks them.
func hourly(loc *time.Location, from time.Time, n int) []Snap {
	var out []Snap
	for i := 0; i < n; i++ {
		at := from.Add(time.Duration(i) * time.Hour)
		out = append(out, Snap{Dataset: "zroot/data/config-1", Name: ScheduledName(SlotPeriod(at, loc), at), Created: at, Origin: "schedule"})
	}
	return out
}

// The expected set is worked out on its own, by looking back from now one period at a time, and not by
// the bucket code the retention uses.
func expected(snaps []Snap, now time.Time, loc *time.Location, keep Keep) map[string]bool {
	want := map[string]bool{}
	newestIn := func(from, to time.Time) {
		var best *Snap
		for i := range snaps {
			s := snaps[i]
			if !s.Created.Before(from) && s.Created.Before(to) && (best == nil || s.Created.After(best.Created)) {
				best = &snaps[i]
			}
		}
		if best != nil {
			want[best.Full()] = true
		}
	}
	h := now.UTC().Truncate(time.Hour)
	for i := 0; i < keep.Hourly; i++ {
		newestIn(h.Add(-time.Duration(i)*time.Hour), h.Add(-time.Duration(i-1)*time.Hour))
	}
	l := now.In(loc)
	for i := 0; i < keep.Daily; i++ {
		d := time.Date(l.Year(), l.Month(), l.Day()-i, 0, 0, 0, 0, loc)
		newestIn(d, time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, loc))
	}
	for i := 0; i < keep.Weekly; i++ {
		d := time.Date(l.Year(), l.Month(), l.Day()-int(l.Weekday())-7*i, 0, 0, 0, 0, loc)
		newestIn(d, time.Date(d.Year(), d.Month(), d.Day()+7, 0, 0, 0, 0, loc))
	}
	for i := 0; i < keep.Monthly; i++ {
		d := time.Date(l.Year(), l.Month()-time.Month(i), 1, 0, 0, 0, 0, loc)
		newestIn(d, time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, loc))
	}
	return want
}

func TestRetentionOverAYear(t *testing.T) {
	lon, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Skip("no zone database")
	}
	from := time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)
	snaps := hourly(lon, from, 24*400) // 400 days, across both clock changes
	now := snaps[len(snaps)-1].Created.Add(30 * time.Minute)
	for _, keep := range []Keep{{48, 30, 0, 0}, {24, 7, 4, 12}, {0, 0, 0, 3}, {168, 365, 104, 120}, {0, 0, 0, 0}, {1, 0, 0, 0}} {
		gone := map[string]bool{}
		for _, s := range Retention(snaps, keep, now, lon) {
			gone[s.Full()] = true
		}
		want := expected(snaps, now, lon, keep)
		for _, s := range snaps {
			if want[s.Full()] == gone[s.Full()] {
				t.Fatalf("keep %+v: %s is kept=%v and removed=%v", keep, s.Name, want[s.Full()], gone[s.Full()])
			}
		}
	}
	// The control for the loop above: it does keep something, and does remove something.
	g := Retention(snaps, Keep{48, 30, 0, 0}, now, lon)
	if len(g) == 0 || len(g) >= len(snaps) {
		t.Fatalf("removes %d of %d", len(g), len(snaps))
	}
	// The count that stays is what was asked for, at most: 48 hourly and 30 daily overlap on the last day.
	left := len(snaps) - len(g)
	if left < 48 || left > 78 {
		t.Errorf("%d left", left)
	}
}

func TestRetentionSparesWhatIsNotTheSchedules(t *testing.T) {
	lon := time.UTC
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	old := now.Add(-400 * 24 * time.Hour)
	mk := func(name, origin string, mod func(*Snap)) Snap {
		s := Snap{Dataset: "zroot/data/config-1", Name: name, Created: old, Origin: origin}
		if mod != nil {
			mod(&s)
		}
		return s
	}
	snaps := []Snap{
		mk("fw-hourly-20250101T0000Z", "schedule", nil), // the control: old and the schedule's, so it goes
		mk("fw-hourly-20250102T0000Z", "schedule", func(s *Snap) { s.Holds = []string{HoldKeep} }),
		mk("fw-hourly-20250103T0000Z", "schedule", func(s *Snap) { s.Clones = []string{"zroot/data/config-2"} }),
		mk("before-upgrade", "manual", nil),
		mk("update-1", "update", nil),
		mk("pre-1.0", "addon", nil),
		mk("fw-hourly-looks-like-ours", "", nil), // named like ours, with no mark: not ours
		mk("some-other-tool", "", nil),
	}
	// A snapshot goes when newer ones have taken its place: 60 recent ones, each in an hour and a day of
	// its own, push the old three out of both counts.
	for i := 0; i < 60; i++ {
		at := now.Add(-time.Duration(i) * 25 * time.Hour)
		snaps = append(snaps, Snap{Dataset: "zroot/data/config-1", Name: "fw-hourly-" + at.Format("20060102T1504Z"), Created: at, Origin: "schedule"})
	}
	gone := map[string]bool{}
	for _, s := range Retention(snaps, Keep{48, 30, 0, 0}, now, lon) {
		gone[s.Name] = true
	}
	if !gone["fw-hourly-20250101T0000Z"] {
		t.Error("the control, an old scheduled snapshot with nothing holding it, was kept")
	}
	for _, n := range []string{"fw-hourly-20250102T0000Z", "fw-hourly-20250103T0000Z", "before-upgrade", "update-1", "pre-1.0", "fw-hourly-looks-like-ours", "some-other-tool"} {
		if gone[n] {
			t.Errorf("%s was removed", n)
		}
	}
}

// Retention counts the last N buckets that hold a snapshot, so a clock that is ahead, and a
// box switched on after longer than its retention, lose nothing until newer snapshots take their place.
// The controls: with the right clock and a new snapshot, the oldest go, as before.
func TestRetentionNeverEmptiesTheHistory(t *testing.T) {
	lon := time.UTC
	from := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	snaps := hourly(lon, from, 48+28*24) // 48 hours and 28 days of hourly snapshots
	last := snaps[len(snaps)-1].Created
	keep := Keep{48, 30, 0, 0}
	right := Retention(snaps, keep, last.Add(30*time.Minute), lon)
	if len(right) == 0 || len(right) >= len(snaps)-40 {
		t.Fatalf("control: the right clock removes %d of %d", len(right), len(snaps))
	}
	for name, now := range map[string]time.Time{
		"a clock a year ahead":      last.Add(365 * 24 * time.Hour),
		"forty days after the last": last.Add(40 * 24 * time.Hour),
		"a clock a year behind":     last.Add(-365 * 24 * time.Hour),
	} {
		got := Retention(snaps, keep, now, lon)
		if len(got) != len(right) {
			t.Errorf("%s: %d removed of %d, the right clock removes %d", name, len(got), len(snaps), len(right))
		}
	}
	// A new snapshot takes the place of the oldest kept one, and only that.
	next := append(append([]Snap{}, snaps...), Snap{Dataset: snaps[0].Dataset, Name: "fw-hourly-new", Created: last.Add(365 * 24 * time.Hour), Origin: "schedule"})
	if got := Retention(next, keep, last.Add(365*24*time.Hour), lon); len(got) <= len(right) || len(got) > len(right)+2 {
		t.Errorf("one new snapshot moved the removals from %d to %d", len(right), len(got))
	}
}

func TestOriginOf(t *testing.T) {
	for _, c := range []struct {
		s    Snap
		want string
	}{{Snap{Origin: "manual"}, "manual"}, {Snap{Name: "update-2"}, "update"}, {Snap{Name: "pre-1.2"}, "addon"}, {Snap{Name: "x"}, "other"}, {Snap{Name: "update-2", Origin: "schedule"}, "schedule"}} {
		if got := OriginOf(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	_ = fmt.Sprint
}

// The tag the boot environment code holds its snapshots with is the one the snapshot view protects.
func TestUpdateHoldTagIsShared(t *testing.T) {
	if HoldUpdate != bootenv.HoldUpdate {
		t.Errorf("%q and %q", HoldUpdate, bootenv.HoldUpdate)
	}
}

// A-3180: after a clock that was ahead for longer than the retention, the snapshots it
// stamped in the future were the newest buckets, and each new snapshot was destroyed in the tick that
// took it. A snapshot taken at the right time is now kept, and the future ones give way to the new
// ones one for one. The control: the same history stamped in the past, where the oldest goes.
func TestRetentionKeepsWhatIsTakenAfterAClockThatWasAhead(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 11, 24, 12, 30, 0, 0, time.UTC)
	keep := Keep{48, 0, 0, 0}
	ahead := hourly(loc, now.Add(365*24*time.Hour), 60)
	taken := Snap{Dataset: ahead[0].Dataset, Name: "fw-hourly-now", Created: now, Origin: "schedule"}
	got := Retention(append(append([]Snap{}, ahead...), taken), keep, now, loc)
	for _, s := range got {
		if s.Name == taken.Name {
			t.Errorf("the snapshot just taken is destroyed: %d removed", len(got))
		}
	}
	if len(got) != 60+1-48 {
		t.Errorf("%d removed of 61, want 13: the oldest of the future ones", len(got))
	}
	if n := Ahead(append(ahead, taken), now); n != 60 {
		t.Errorf("Ahead: %d, want 60", n)
	}
	// Each new snapshot pushes one future one out, and none of the new ones go.
	var series []Snap
	kept := append([]Snap{}, ahead[len(ahead)-48:]...)
	for i := 0; i < 5; i++ {
		s := Snap{Dataset: ahead[0].Dataset, Name: fmt.Sprintf("fw-hourly-new%d", i), Created: now.Add(time.Duration(i) * time.Hour), Origin: "schedule"}
		series = append(series, s)
		all := append(append([]Snap{}, kept...), series...)
		gone := Retention(all, keep, s.Created.Add(time.Minute), loc)
		if len(gone) != len(all)-48 {
			t.Errorf("tick %d: %d removed of %d", i, len(gone), len(all))
		}
		for _, g := range gone {
			if strings.HasPrefix(g.Name, "fw-hourly-new") {
				t.Errorf("tick %d: a snapshot taken at the right time is destroyed: %s", i, g.Name)
			}
		}
		kept = slices.DeleteFunc(all, func(x Snap) bool { return slices.ContainsFunc(gone, func(g Snap) bool { return g.Full() == x.Full() }) })
		kept = slices.DeleteFunc(kept, func(x Snap) bool { return strings.HasPrefix(x.Name, "fw-hourly-new") })
	}
	// Control: the same history in the past, the oldest go and the new one stays.
	past := hourly(loc, now.Add(-61*time.Hour), 60)
	got = Retention(append(append([]Snap{}, past...), taken), keep, now, loc)
	if len(got) != 13 || slices.ContainsFunc(got, func(s Snap) bool { return s.Name == taken.Name }) {
		t.Errorf("control: %d removed, the new one among them: %v", len(got), slices.ContainsFunc(got, func(s Snap) bool { return s.Name == taken.Name }))
	}
}
