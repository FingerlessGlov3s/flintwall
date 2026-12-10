package clock

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func putStamp(dir string, at int64) {
	os.WriteFile(filepath.Join(dir, "stamp"), []byte(strconv.FormatInt(at, 10)+"\n"), 0o644)
}

// Two lines that come from one party (a pool, a lease's servers, a name on both families) are
// not several sources that agree. Control: the same lines from two configured rows lower the stamp.
// The sources and their authentication are asked for by address.
func TestSeveralSourcesAreSeveralParties(t *testing.T) {
	ctx := context.Background()
	future := t0.AddDate(73, 0, 0).Unix()
	for _, c := range []struct {
		name    string
		parties int
		src     string
		want    bool
	}{
		{"one pool row, two answers", 1, twoSources, false},
		{"two rows", 2, twoSources, true},
		{"one name on both families", 1, "^,*,192.0.2.1,2,6,377,12,0,0,0\n^,+,2001:db8::1,2,6,377,12,0,0,0\n", false},
		{"two rows, one on each family", 2, "^,*,192.0.2.1,2,6,377,12,0,0,0\n^,+,2001:db8::1,2,6,377,12,0,0,0\n", true},
	} {
		ch := &chrony{leap: "Normal", sources: c.src}
		s, dir := newSub(t, ch, &fakeSys{})
		s.applied.Parties = c.parties
		putStamp(dir, future)
		s.WriteStamp(ctx)
		if lowered := stampAt(dir) == t0.Unix(); lowered != c.want {
			t.Errorf("%s: lowered %v, want %v", c.name, lowered, c.want)
		}
		for _, a := range ch.calls {
			if (slices.Contains(a, "sources") || slices.Contains(a, "authdata")) && !slices.Contains(a, "-n") {
				t.Errorf("%s: chronyc %v is asked by name", c.name, a)
			}
		}
	}
}

// One unauthenticated source that puts the clock far ahead of the stamp does not move it; the
// shutdown marker is not made. Controls: a move within the uptime and a margin, an authenticated source and two
// parties that agree each move it.
func TestOnePlainSourceDoesNotMoveTheStampFarForward(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		behind  time.Duration
		ch      chrony
		parties int
		want    bool // moved
	}{
		{"a year ahead, one plain source", 365 * 24 * time.Hour, chrony{leap: "Normal", sources: oneSource}, 1, false},
		{"a year ahead, one plain source on IPv6", 365 * 24 * time.Hour, chrony{leap: "Normal", sources: "^,*,2001:db8::1,2,6,377,12,0,0,0\n"}, 1, false},
		{"an hour ahead after ten minutes up", time.Hour, chrony{leap: "Normal", sources: oneSource}, 1, true},
		{"a year ahead, over NTS", 365 * 24 * time.Hour, chrony{leap: "Normal", sources: oneSource, authdata: "192.0.2.1,NTS,0,0,0,0,0,0,0,0\n"}, 1, true},
		{"a year ahead, two parties", 365 * 24 * time.Hour, chrony{leap: "Normal"}, 2, true},
	} {
		ch := c.ch
		s, dir := newSub(t, &ch, &fakeSys{})
		s.applied.Parties = c.parties
		old := t0.Add(-c.behind).Unix()
		putStamp(dir, old)
		s.WriteStamp(ctx)
		if moved := stampAt(dir) == t0.Unix(); moved != c.want {
			t.Errorf("%s: moved %v (stamp %d), want %v", c.name, moved, stampAt(dir), c.want)
		}
		if !c.want && hasTrusted(dir) {
			t.Errorf("%s: the shutdown marker was made for a clock that was held", c.name)
		}
	}
}

// A clock found checked earlier this boot that then follows its own reference still moves the stamp
// forward. Control: a clock that followed its own reference from the start writes nothing.
func TestTheStampFollowsAfterTheSourcesGo(t *testing.T) {
	ctx := context.Background()
	ch := &chrony{leap: "Normal", sources: oneSource}
	now := t0
	s, dir := newSub(t, ch, &fakeSys{})
	s.o.Now = func() time.Time { return now }
	s.WriteStamp(ctx)
	if stampAt(dir) != t0.Unix() {
		t.Fatalf("the first stamp: %d", stampAt(dir))
	}
	ch.refid = localRefID
	now = t0.Add(2 * time.Hour)
	s.WriteStamp(ctx)
	if stampAt(dir) != now.Unix() {
		t.Errorf("on the local reference after a checked clock: stamp %d, want %d", stampAt(dir), now.Unix())
	}

	ch2 := &chrony{leap: "Normal", sources: oneSource, refid: localRefID}
	s2, dir2 := newSub(t, ch2, &fakeSys{})
	s2.WriteStamp(ctx)
	if stampAt(dir2) != -1 || hasTrusted(dir2) {
		t.Errorf("control: the local reference from the start wrote %d", stampAt(dir2))
	}
}

// A-4081: the marker that this boot's clock was checked is made by the first good pass. When one plain
// source later steps the clock far ahead, the hourly stamp is held, and the marker is taken away as well, or the
// shutdown writes the far time as the next boot's floor and the clock guard trusts the clock. Controls: before the
// step the marker is there, and the same step over NTS (two parties) moves the stamp and keeps it.
func TestAForwardHoldTakesTheCheckedMarkerAway(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		parties int
		held    bool
	}{
		{"one plain source", 1, true},
		{"control: two parties agree", 2, false},
	} {
		ch := &chrony{leap: "Normal", sources: oneSource}
		if c.parties == 2 {
			ch.sources = ""
		}
		now := t0
		s, dir := newSub(t, ch, &fakeSys{})
		s.applied.Parties = c.parties
		s.o.Now = func() time.Time { return now }
		s.WriteStamp(ctx)
		if !hasTrusted(dir) || stampAt(dir) != t0.Unix() {
			t.Fatalf("%s: the first good pass made no marker (%v, stamp %d)", c.name, hasTrusted(dir), stampAt(dir))
		}
		now = t0.Add(400 * 24 * time.Hour) // one source answers a year ahead
		s.WriteStamp(ctx)
		if got := hasTrusted(dir); got == c.held {
			t.Errorf("%s: the marker is %v after the step, want %v", c.name, got, !c.held)
		}
		if moved := stampAt(dir) == now.Unix(); moved == c.held {
			t.Errorf("%s: stamp moved %v, want %v", c.name, moved, !c.held)
		}
		if c.held {
			// And the sources then agree (put right by a second party): the marker comes back.
			s.applied.Parties = 2
			ch.sources = ""
			s.WriteStamp(ctx)
			if !hasTrusted(dir) {
				t.Errorf("%s: the marker did not come back once the clock was checked", c.name)
			}
		}
	}
}
