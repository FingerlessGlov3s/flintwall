// Package snapshot is /system/snapshot: the ZFS snapshots of the config and data datasets as a view with
// actions, the schedule that takes them and the retention that removes them (A-1419, A-1420, A-1423).
package snapshot

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// User properties a snapshot of ours carries.
const (
	PropOrigin   = "org.flintwall:origin"
	PropBy       = "org.flintwall:by"
	PropRevision = "org.flintwall:revision"
	PropComment  = "org.flintwall:comment"
	// PropVersions records, on a snapshot of addon datasets, "addon:<name>=<version>" for each, space
	// separated: a restore across a version is refused, as the data may not suit the other code.
	PropVersions = "org.flintwall:versions"
	// HoldKeep is the tag of an operator's hold.
	HoldKeep = "flintwall-keep"
	// HoldUpdate is the tag of an update's snapshots.
	HoldUpdate = "flintwall-update"
)

// Snap is one snapshot as read.
type Snap struct {
	Dataset  string // the full ZFS dataset, zroot/data/config-1
	Name     string // after the @
	Created  time.Time
	Used     int64
	Refer    int64
	Written  int64
	Origin   string // the property, "" when unset
	By       string
	Revision string
	Comment  string
	Holds    []string
	Clones   []string
}

// Full is dataset@snapshot.
func (s Snap) Full() string { return s.Dataset + "@" + s.Name }

// ValidName is E-SNAP-1: a manual name has no @ or /, does not start with a reserved prefix, and is at
// most 64 characters.
func ValidName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("E-SNAP-1: a snapshot needs a name")
	case len(name) > 64:
		return fmt.Errorf("E-SNAP-1: %q is over 64 characters", name)
	case strings.ContainsAny(name, "@/ \t\n#,"):
		return fmt.Errorf("E-SNAP-1: %q holds a character a snapshot name cannot (@, /, a space, # or a comma)", name)
	}
	for _, p := range []string{"fw-", "update-", "pre-"} {
		if strings.HasPrefix(name, p) {
			return fmt.Errorf("E-SNAP-1: names starting with %s are the box's own", p)
		}
	}
	return nil
}

// Periods, longest first.
const (
	Hourly  = "hourly"
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"
)

// ScheduledName is a scheduled snapshot's name.
func ScheduledName(period string, at time.Time) string {
	return "fw-" + period + "-" + at.UTC().Format("20060102T1504Z")
}

// IsScheduled says a snapshot was taken by the schedule: named for it and marked as so.
func IsScheduled(s Snap) bool { return strings.HasPrefix(s.Name, "fw-") && s.Origin == "schedule" }

// OriginOf is what the snapshot reads as: its property, else its name, else other.
func OriginOf(s Snap) string {
	if s.Origin != "" {
		return s.Origin
	}
	switch {
	case strings.HasPrefix(s.Name, "update-"):
		return "update"
	case strings.HasPrefix(s.Name, "pre-"):
		return "addon"
	}
	return "other"
}

// SlotPeriod is the longest period a snapshot taken at t serves, in loc: the 1st at midnight is monthly, a
// Sunday's midnight weekly, midnight daily, any other top of the hour hourly.
func SlotPeriod(t time.Time, loc *time.Location) string {
	l := t.In(loc)
	if l.Hour() == 0 && l.Minute() == 0 {
		switch {
		case l.Day() == 1:
			return Monthly
		case l.Weekday() == time.Sunday:
			return Weekly
		default:
			return Daily
		}
	}
	return Hourly
}

// Keep is how many of each period retention keeps.
type Keep struct{ Hourly, Daily, Weekly, Monthly int }

// bucket is the calendar period a time falls in.
func bucket(period string, t time.Time, loc *time.Location) string {
	switch period {
	case Hourly:
		return t.UTC().Format("2006010215")
	case Daily:
		return t.In(loc).Format("20060102")
	case Weekly:
		l := t.In(loc)
		start := time.Date(l.Year(), l.Month(), l.Day()-int(l.Weekday()), 0, 0, 0, 0, loc)
		return start.Format("20060102")
	default:
		return t.In(loc).Format("200601")
	}
}

// Buckets lists the n most recent calendar buckets of a period up to now, newest first. They are counted
// on the calendar and not by stepping back a fixed time, which a clock change would make skip a day.
func Buckets(period string, now time.Time, loc *time.Location, n int) []string {
	out := make([]string, 0, n)
	l := now.In(loc)
	for i := 0; i < n; i++ {
		var t time.Time
		switch period {
		case Hourly:
			t = now.UTC().Truncate(time.Hour).Add(-time.Duration(i) * time.Hour)
		case Daily:
			t = time.Date(l.Year(), l.Month(), l.Day()-i, 12, 0, 0, 0, loc)
		case Weekly:
			t = time.Date(l.Year(), l.Month(), l.Day()-int(l.Weekday())-7*i, 12, 0, 0, 0, loc)
		default:
			t = time.Date(l.Year(), l.Month()-time.Month(i), 1, 12, 0, 0, 0, loc)
		}
		out = append(out, bucket(period, t, loc))
	}
	return out
}

// Ahead counts the scheduled snapshots stamped later than now, which a clock that was ahead left.
func Ahead(snaps []Snap, now time.Time) int {
	n := 0
	for _, s := range snaps {
		if IsScheduled(s) && s.Created.After(now) {
			n++
		}
	}
	return n
}

// Retention returns the scheduled snapshots to destroy: of those the schedule took, the newest in each of
// the last N buckets of each period that hold one is kept, and everything else goes, except a snapshot with a
// hold or clones. A snapshot the schedule did not take is never in the answer.
func Retention(snaps []Snap, keep Keep, now time.Time, loc *time.Location) []Snap {
	return RetentionSuspect(snaps, keep, now, loc, nil)
}

// RetentionSuspect is Retention with the snapshots whose stamp cannot be believed named (by full name): a
// bucket that holds only those takes a place after every other bucket, so a snapshot taken while the clock
// was behind does not push out the real ones (A-3440).
func RetentionSuspect(snaps []Snap, keep Keep, now time.Time, loc *time.Location, suspect map[string]bool) []Snap {
	var mine []Snap
	for _, s := range snaps {
		if IsScheduled(s) {
			mine = append(mine, s)
		}
	}
	// Per dataset: a config and a state snapshot of one hour are separate series.
	byDS := map[string][]Snap{}
	for _, s := range mine {
		byDS[s.Dataset] = append(byDS[s.Dataset], s)
	}
	var out []Snap
	for _, group := range byDS {
		keepSet := map[string]bool{}
		for _, p := range []struct {
			period string
			n      int
		}{{Hourly, keep.Hourly}, {Daily, keep.Daily}, {Weekly, keep.Weekly}, {Monthly, keep.Monthly}} {
			if p.n <= 0 {
				continue
			}
			// The last N buckets that hold a snapshot, not the last N on the calendar: a clock that is ahead, or
			// a box switched on after longer than its retention, has no snapshot in the calendar's last N
			// buckets and would lose them all in one pass. Counted this way a snapshot goes only when newer
			// ones have taken its place (A-3022).
			held := map[string]bool{}
			solid := map[string]bool{} // buckets that hold a snapshot whose stamp is believed
			for _, s := range group {
				b := bucket(p.period, s.Created, loc)
				held[b] = true
				if !suspect[s.Full()] {
					solid[b] = true
				}
			}
			var occupied []string
			for b := range held {
				occupied = append(occupied, b)
			}
			// Newest first, but a bucket later than now's comes after every bucket up to now: snapshots
			// stamped while the clock was ahead keep a place only while there is room, and a snapshot taken
			// at the right time is never pushed out by them (A-3180). With nothing up to now (a
			// clock that went back) they fill the places, newest first, as before.
			nowB := bucket(p.period, now, loc)
			sort.Slice(occupied, func(i, j int) bool {
				if si, sj := !solid[occupied[i]], !solid[occupied[j]]; si != sj {
					return !si
				}
				fi, fj := occupied[i] > nowB, occupied[j] > nowB
				if fi != fj {
					return !fi
				}
				return occupied[i] > occupied[j]
			})
			wanted := map[string]bool{}
			for _, b := range occupied[:min(p.n, len(occupied))] {
				wanted[b] = true
			}
			newest := map[string]Snap{}
			for _, s := range group {
				b := bucket(p.period, s.Created, loc)
				if wanted[b] {
					if cur, ok := newest[b]; !ok || s.Created.After(cur.Created) {
						newest[b] = s
					}
				}
			}
			for _, s := range newest {
				keepSet[s.Full()] = true
			}
		}
		for _, s := range group {
			if keepSet[s.Full()] || len(s.Holds) > 0 || len(s.Clones) > 0 {
				continue
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Full() < out[j].Full() })
	return out
}
