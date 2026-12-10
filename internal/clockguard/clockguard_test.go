package clockguard

import (
	"strings"
	"testing"
	"time"
)

type fake struct {
	wall time.Time
	el   time.Duration
}

func (f *fake) advance(d time.Duration) { f.wall, f.el = f.wall.Add(d), f.el+d }
func (f *fake) step(d time.Duration)    { f.wall = f.wall.Add(d) }

func newFake() (*fake, *Guard) {
	f := &fake{wall: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	g := New(func() time.Time { return f.wall }, func() time.Duration { return f.el })
	g.Check()
	return f, g
}

// Control: time passing a day at a time (the clock and the elapsed clock agree) is never held, whatever
// the total; a step is.
func TestForwardStepHoldsCuts(t *testing.T) {
	f, g := newFake()
	for i := 0; i < 400; i++ {
		f.advance(24 * time.Hour)
		if !g.Allow("audit", 1, 100) {
			t.Fatalf("day %d: time passing was held", i)
		}
	}
	f.step(2 * 365 * 24 * time.Hour)
	if g.Allow("audit", 1, 100) {
		t.Fatal("a two year step did not hold the cut")
	}
	if r := g.Reasons(); len(r) != 1 || !strings.HasPrefix(r[0], "audit: ") {
		t.Fatalf("reasons %v", r)
	}
	// Put back: released, and the place may cut again.
	f.step(-2 * 365 * 24 * time.Hour)
	if !g.Allow("audit", 1, 100) {
		t.Fatal("not released when the clock was put back")
	}
	if len(g.Reasons()) != 0 {
		t.Fatalf("reasons stand after release: %v", g.Reasons())
	}
}

// A step that stays is held for Hold, and then taken as the time (cap permitting).
func TestStepHeldForHoldThenAccepted(t *testing.T) {
	f, g := newFake()
	f.step(90 * 24 * time.Hour)
	if g.Allow("snap", 1, 100) {
		t.Fatal("not held")
	}
	f.advance(g.Hold - time.Hour)
	if g.Allow("snap", 1, 100) {
		t.Fatal("released early")
	}
	f.advance(2 * time.Hour)
	if !g.Allow("snap", 1, 100) {
		t.Fatal("still held after Hold")
	}
}

// A small step (a time source's correction) is neither held nor remembered, and a backward step holds nothing.
func TestSmallAndBackwardStepsAreNotHeld(t *testing.T) {
	f, g := newFake()
	f.step(time.Minute)
	if !g.Allow("a", 1, 100) {
		t.Error("a minute held")
	}
	f.step(-48 * time.Hour)
	if !g.Allow("a", 1, 100) {
		t.Error("a step back held")
	}
}

// The cap holds without any step: most of a place at once is refused; half or less goes.
func TestMostAtOnceIsRefused(t *testing.T) {
	_, g := newFake()
	if g.Allow("log", 6, 10) {
		t.Error("6 of 10 allowed")
	}
	if !g.Allow("log", 5, 10) {
		t.Error("5 of 10 refused")
	}
	if len(g.Reasons()) != 0 {
		t.Errorf("a refusal stands after an allowed pass: %v", g.Reasons())
	}
	if !g.Allow("log", 0, 0) {
		t.Error("nothing to cut refused")
	}
}

// The real clock's guard: no step in a plain run.
func TestRealClockIsNotHeld(t *testing.T) {
	g := NewReal()
	g.Check()
	time.Sleep(5 * time.Millisecond)
	if h, _ := g.Held(); h {
		t.Error("the system clock held with no step")
	}
}

// A refusal by the one-pass cap that has stood for 7 days on the same place is accepted, and the alarm's notes
// say so; until then it is refused and says when it will give way. Control: a pass under the cap is never held,
// and a place that was allowed in between starts its count again.
func TestCapRefusalIsAcceptedAfterSevenDays(t *testing.T) {
	f, g := newFake()
	if !g.Allow("audit", 40, 100) {
		t.Fatal("control: a cut under the cap was held")
	}
	if g.Allow("audit", 60, 100) {
		t.Fatal("a cut of 60 of 100 was not refused")
	}
	if r := g.Reasons(); len(r) != 1 || !strings.Contains(r[0], "7 days") {
		t.Fatalf("the refusal does not say when it gives way: %v", r)
	}
	f.advance(6*24*time.Hour + 23*time.Hour)
	if g.Allow("audit", 60, 100) {
		t.Fatal("accepted a minute short of 7 days")
	}
	if len(g.Notes()) != 0 {
		t.Fatalf("a note before the acceptance: %v", g.Notes())
	}
	f.advance(2 * time.Hour)
	if !g.Allow("audit", 60, 100) {
		t.Fatal("not accepted after 7 days")
	}
	notes := g.Notes()
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "audit: ") || !strings.Contains(notes[0], "accepted") || len(g.Reasons()) != 0 {
		t.Fatalf("notes %v, reasons %v", notes, g.Reasons())
	}
	// The cut was made: the place has little to cut, and the note stays for a day, then goes.
	if !g.Allow("audit", 0, 40) {
		t.Fatal("the place was held after its cut")
	}
	if len(g.Notes()) != 1 {
		t.Fatalf("the note went with the next pass: %v", g.Notes())
	}
	f.advance(NotesFor + time.Minute)
	if len(g.Notes()) != 0 {
		t.Fatalf("the note stayed: %v", g.Notes())
	}
	// A place allowed in between starts again.
	g.Allow("log", 60, 100)
	f.advance(5 * 24 * time.Hour)
	g.Allow("log", 10, 100)
	f.advance(3 * 24 * time.Hour)
	if g.Allow("log", 60, 100) {
		t.Fatal("the count went on across a pass that was allowed")
	}
}

// A forward step cannot bring the 7 days nearer: the wall clock is not what counts, and the days a step held
// the place are not the cap's.
func TestAForwardStepDoesNotShortenTheCapsWait(t *testing.T) {
	f, g := newFake()
	g.Allow("audit", 60, 100)
	f.step(30 * 24 * time.Hour)
	if g.Allow("audit", 60, 100) {
		t.Fatal("a 30 day step let the refusal through")
	}
	f.advance(g.Hold + time.Hour) // the step's hold is over
	if g.Allow("audit", 60, 100) {
		t.Fatal("the day the step held counted as the cap's 7")
	}
	f.advance(6 * 24 * time.Hour)
	if g.Allow("audit", 60, 100) {
		t.Fatal("accepted before 7 days of the cap's own")
	}
	f.advance(2 * 24 * time.Hour)
	if !g.Allow("audit", 60, 100) {
		t.Fatal("not accepted 7 days after the step's hold ended")
	}
}

// The lift lets the places the cap refuses cut once, and says so; a place a forward step holds is not lifted,
// and a place refused after the lift is not either.
func TestLiftOnceLetsTheCappedPlacesCutOnce(t *testing.T) {
	f, g := newFake()
	if got := g.LiftOnce(); len(got) != 0 {
		t.Fatalf("a lift with nothing refused: %v", got)
	}
	g.Allow("audit", 60, 100)
	g.Allow("history", 90, 100)
	g.Allow("quiet", 10, 100)
	if got := g.LiftOnce(); strings.Join(got, ",") != "audit,history" {
		t.Fatalf("lifted %v", got)
	}
	if !g.Allow("audit", 60, 100) || len(g.Notes()) != 1 || !strings.Contains(g.Notes()[0], "operator lifted") {
		t.Fatalf("the lifted place: notes %v", g.Notes())
	}
	if g.Allow("audit", 60, 100) {
		t.Fatal("the lift lasted for more than one cut")
	}
	// history was not asked in between: its lift still stands, once.
	if !g.Allow("history", 90, 100) || g.Allow("history", 90, 100) {
		t.Fatal("history's lift was not once")
	}
	// A forward step holds: not lifted, and still refused.
	f.step(60 * 24 * time.Hour)
	g.Allow("snap", 1, 100)
	if got := g.LiftOnce(); len(got) != 0 {
		t.Fatalf("lifted a place the clock holds: %v", got)
	}
	if g.Allow("snap", 1, 100) {
		t.Fatal("a held place was let through by the lift")
	}
}
