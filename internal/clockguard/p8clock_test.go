package clockguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// T-CLOCK-4, A-4080: the hold a forward step makes is kept in the store, so a restart of the core or a reboot
// does not forget it. The places below are the ones the finding showed to pass no cap at all (the connection
// log, the snapshots) and the ones that lose half (the audit log).

// pbox is a box with the clock subsystem's two answers: whether this boot's clock has been checked, and the stamp.
type pbox struct {
	*box
	trusted bool
	stamp   time.Time
	hasStmp bool
}

func newPBox() *pbox { return &pbox{box: newBox()} }

func (p *pbox) guard(store string) *Guard {
	g := New(func() time.Time { return p.wall }, func() time.Duration { return p.el })
	g.boot = func() (string, float64, bool) { return p.bootID, p.bootClk, true }
	g.SetTrust(func() bool { return p.trusted })
	g.SetStamp(func() (time.Time, bool) { return p.stamp, p.hasStmp })
	g.Check()
	if store != "" {
		g.SetStore(store)
	} else {
		g.Start()
	}
	return g
}

// cuts says whether each place that showed the fault is let cut by age at the sizes the finding ran:
// the connection log and the snapshots (no cap at all), forensic files under 8, the history under 10, the
// audit log at half.
func cuts(g *Guard) map[string]bool {
	return map[string]bool{
		"the connection log": g.AllowFrom("the connection log", 1, 2, 1<<30),
		"the snapshots":      g.AllowFrom("the snapshots", 40, 50, 1<<30),
		"forensic":           g.AllowFrom("forensic", 7, 7, 8),
		"the history":        g.AllowFrom("the history", 9, 9, 10),
		"the audit log":      g.AllowFrom("the audit log", 50, 100, 1),
	}
}

func wantAll(t *testing.T, got map[string]bool, want bool, what string) {
	t.Helper()
	for k, v := range got {
		if v != want {
			t.Errorf("%s: %s allowed=%v, want %v", what, k, v, want)
		}
	}
}

func TestP8RestartKeepsTheHoldOfAForwardStep(t *testing.T) {
	two := 2 * 365 * 24 * time.Hour
	run := func(name string, after func(p *pbox), want bool) {
		t.Run(name, func(t *testing.T) {
			store := filepath.Join(t.TempDir(), "clockguard.json")
			p := newPBox()
			p.trusted, p.stamp, p.hasStmp = true, p.wall, true // the clock was right, and hand set later marks it checked
			g := p.guard(store)
			p.advance(time.Minute)
			p.step(two)
			g.Check()
			if held, _ := g.Held(); !held {
				t.Fatal("the step was not held")
			}
			wantAll(t, cuts(g), false, "before the restart")
			p.advance(time.Minute)
			p.restart()
			after(p)
			g = p.guard(store)
			wantAll(t, cuts(g), want, "after")
		})
	}
	run("a restart inside the day is held", func(p *pbox) {}, false)
	// The hand set is a set the operator checked, so the boot is trusted: the hold still stands (the step was made
	// in this boot, by the clock the guard watched).
	run("a restart of the core with the boot trusted is held", func(p *pbox) { p.trusted = true }, false)
	// Controls: each of the ways it ends.
	run("control: the clock put back", func(p *pbox) { p.step(-two) }, true)
	run("control: a day later", func(p *pbox) { p.advance(25 * time.Hour) }, true)
}

func TestP8RebootKeepsTheHoldUntilTheClockIsChecked(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	p := newPBox()
	p.trusted = true
	g := p.guard(store)
	p.advance(time.Minute)
	p.step(2 * 365 * 24 * time.Hour)
	g.Check()
	wantAll(t, cuts(g), false, "stepped")
	// A reboot: the boot's mark is gone, and the hardware clock still holds the far time.
	p.reboot(2 * time.Minute)
	p.trusted = false
	g = p.guard(store)
	wantAll(t, cuts(g), false, "after the reboot, unchecked")
	reasons := strings.Join(g.Reasons(), "; ")
	if !strings.Contains(reasons, "not been checked against a time source") {
		t.Errorf("the reason does not say which: %s", reasons)
	}
	// Control 1: the clock is checked this boot (chrony synchronised): released.
	p.trusted = true
	wantAll(t, cuts(g), true, "after the boot's clock was checked")
	// Control 2: a day of the boot, never checked.
	p2 := newPBox()
	p2.trusted = true
	store2 := filepath.Join(t.TempDir(), "clockguard.json")
	g2 := p2.guard(store2)
	p2.advance(time.Minute)
	p2.step(2 * 365 * 24 * time.Hour)
	g2.Check()
	p2.reboot(time.Minute)
	p2.trusted = false
	g2 = p2.guard(store2)
	wantAll(t, cuts(g2), false, "second box, unchecked")
	p2.advance(25 * time.Hour)
	wantAll(t, cuts(g2), true, "a day of the boot has passed")
	// A restart in the same boot goes on counting from the reboot's own hold: it is not extended by it.
	p3 := newPBox()
	p3.trusted = true
	store3 := filepath.Join(t.TempDir(), "clockguard.json")
	g3 := p3.guard(store3)
	p3.advance(time.Minute)
	p3.step(365 * 24 * time.Hour)
	g3.Check()
	p3.reboot(time.Minute)
	p3.trusted = false
	g3 = p3.guard(store3)
	p3.advance(20 * time.Hour)
	p3.restart()
	g3 = p3.guard(store3)
	wantAll(t, cuts(g3), false, "a restart 20 hours into the boot")
	p3.advance(5 * time.Hour)
	wantAll(t, cuts(g3), true, "25 hours into the boot, counted from the first look")
}

// The core did not see the step: the clock came up ahead (a time source answered before the core started, or the
// hardware clock holds a far time). The last time it was known right says so.
func TestP8AClockFarAheadOfTheStampAtStartIsHeld(t *testing.T) {
	week := 7 * 24 * time.Hour
	cases := []struct {
		name    string
		stamp   func(p *pbox) time.Time
		trusted bool
		hasStmp bool
		held    bool
	}{
		{"two years ahead of the stamp", func(p *pbox) time.Time { return p.wall.Add(-2 * 365 * 24 * time.Hour) }, false, true, true},
		{"control: ahead by what the box has been up and a little", func(p *pbox) time.Time { return p.wall.Add(-time.Duration(p.bootClk)*time.Second - 5*time.Minute) }, false, true, false},
		{"control: the boot's clock is checked", func(p *pbox) time.Time { return p.wall.Add(-week) }, true, true, false},
		{"control: no stamp to compare with", func(p *pbox) time.Time { return time.Time{} }, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newPBox()
			p.trusted, p.hasStmp = c.trusted, c.hasStmp
			p.stamp = c.stamp(p)
			g := p.guard(filepath.Join(t.TempDir(), "clockguard.json"))
			wantAll(t, cuts(g), !c.held, "at start")
			if c.held {
				r := strings.Join(g.Reasons(), "; ")
				if !strings.Contains(r, "last time it was known to be right") {
					t.Errorf("the reason does not say which: %s", r)
				}
				// Ends when the clock is checked, or after Hold.
				p.trusted = true
				wantAll(t, cuts(g), true, "after the check")
			}
		})
	}
	// Ends after a day of this boot with no check.
	p := newPBox()
	p.stamp, p.hasStmp = p.wall.Add(-week), true
	g := p.guard("")
	wantAll(t, cuts(g), false, "start")
	p.advance(25 * time.Hour)
	wantAll(t, cuts(g), true, "a day on")
}

// The 7 days of a cap refusal are not completed by a clock that came up a week ahead, nor accepted
// while the boot's clock has been checked by nobody.
func TestP8AcceptanceAsksTheClockIsChecked(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	p := newPBox()
	p.trusted = true
	g := p.guard(store)
	if g.Allow("audit", 90, 100) {
		t.Fatal("the cap did not refuse")
	}
	p.advance(time.Hour)
	// Reboot with the wall clock 8 days on, which the wall clock counts as the 7 days.
	p.reboot(8 * 24 * time.Hour)
	p.trusted = false
	g = p.guard(store)
	if g.Allow("audit", 90, 100) {
		t.Fatal("accepted at the first pass of a boot whose clock nobody has checked")
	}
	if r := strings.Join(g.Reasons(), ";"); !strings.Contains(r, "not been checked against a time source") {
		t.Errorf("the reason does not say why: %s", r)
	}
	// The operator's way through is not asked about the clock.
	if lifted := g.LiftOnce(); len(lifted) != 1 {
		t.Fatalf("lifted %v", lifted)
	}
	if !g.Allow("audit", 90, 100) {
		t.Error("release-retention did not let it through")
	}
	// Control: the same record, with the clock checked, is accepted at once.
	p2 := newPBox()
	p2.trusted = true
	store2 := filepath.Join(t.TempDir(), "clockguard.json")
	g2 := p2.guard(store2)
	g2.Allow("audit", 90, 100)
	p2.advance(time.Hour)
	p2.reboot(8 * 24 * time.Hour)
	g2 = p2.guard(store2)
	if !g2.Allow("audit", 90, 100) {
		t.Fatal("control: eight days off with the clock checked was not accepted")
	}
	// And the checked clock released later in the boot accepts what waited.
	p.trusted = true
	if g.Allow("audit", 90, 100) == false && len(g.Notes()) == 0 {
		t.Error("a refusal that stood its week is not accepted once the clock is checked")
	}
}

// The held file the log daemon reads exists exactly while the cuts are held.
func TestP8HeldFileFollowsTheHold(t *testing.T) {
	dir := t.TempDir()
	held := filepath.Join(dir, "run", "clock-held")
	p := newPBox()
	p.trusted = true
	g := p.guard("")
	g.SetHeldFile(held)
	if _, err := os.Stat(held); err == nil {
		t.Fatal("the file is there with nothing held")
	}
	p.advance(time.Minute)
	p.step(48 * time.Hour)
	g.Check()
	b, err := os.ReadFile(held)
	if err != nil || !strings.Contains(string(b), "moved forward") {
		t.Fatalf("held, and the file says %q (%v)", b, err)
	}
	p.step(-48 * time.Hour)
	g.Check()
	if _, err := os.Stat(held); err == nil {
		t.Error("the clock was put back and the file is still there")
	}
}

// A hold from before the start ends when the boot's clock is checked, and a hand set marks it checked: a clock an
// operator then steps forward is a step this process saw, and the hold stays. Control: the check alone ends it.
func TestP8NewStepWhileCarriedIsALiveHold(t *testing.T) {
	mk := func() *pbox {
		p := newPBox()
		p.stamp, p.hasStmp = p.wall.Add(-30*24*time.Hour), true
		return p
	}
	p := mk()
	g := p.guard("")
	wantAll(t, cuts(g), false, "carried at the start")
	p.advance(time.Minute)
	p.trusted = true // the operator sets the clock: checked...
	p.step(10 * 24 * time.Hour)
	g.Check()
	wantAll(t, cuts(g), false, "...and stepped forward by the same set")
	// Control: the check alone ends the carried hold.
	p2 := mk()
	g2 := p2.guard("")
	wantAll(t, cuts(g2), false, "second box at the start")
	p2.advance(time.Minute)
	p2.trusted = true
	wantAll(t, cuts(g2), true, "the check alone")
}
