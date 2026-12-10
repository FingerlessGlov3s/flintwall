package clockguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A box is a wall clock, a boot clock with its id, and a process start. A restart makes a new Guard on the same
// wall and boot clocks; a reboot changes the boot id and starts the boot clock again.
type box struct {
	wall    time.Time
	bootID  string
	bootClk float64
	start   time.Time // the process's start, by the wall clock before any step
	el      time.Duration
}

func (b *box) advance(d time.Duration) {
	b.wall = b.wall.Add(d)
	b.bootClk += d.Seconds()
	b.el += d
}
func (b *box) step(d time.Duration) { b.wall = b.wall.Add(d) }
func (b *box) restart()             { b.el = 0 }
func (b *box) reboot(down time.Duration) {
	b.wall = b.wall.Add(down)
	b.bootID, b.bootClk, b.el = b.bootID+"x", 0, 0
}

func (b *box) guard(store string) *Guard {
	g := New(func() time.Time { return b.wall }, func() time.Duration { return b.el })
	g.boot = func() (string, float64, bool) { return b.bootID, b.bootClk, true }
	g.Check()
	if store != "" {
		g.SetStore(store)
	}
	return g
}

func newBox() *box {
	return &box{wall: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), bootID: "boot-a", bootClk: 5000}
}

const week = 7 * 24 * time.Hour

func refused(g *Guard) bool { return !g.Allow("audit", 90, 100) }

func TestRestartKeepsTheCountWithinABoot(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	b := newBox()
	g := b.guard(store)
	if !refused(g) {
		t.Fatal("the cap did not refuse")
	}
	b.advance(6 * 24 * time.Hour)
	if !refused(g) {
		t.Fatal("accepted after 6 days")
	}
	// The core restarts three times a day apart, as updates do: the count goes on.
	for i := 0; i < 3; i++ {
		b.advance(5 * time.Hour)
		b.restart()
		g = b.guard(store)
	}
	b.advance(time.Hour) // 6 days and 16 hours
	if !refused(g) {
		t.Fatal("accepted before 7 days after restarts")
	}
	b.advance(24 * time.Hour)
	if refused(g) {
		t.Fatal("not accepted after 7 days across restarts")
	}
	if n := g.Notes(); len(n) != 1 || !strings.Contains(n[0], "audit") {
		t.Fatalf("notes %v", n)
	}
}

// Control: with no store a restart begins the count again, so the same history never reaches 7 days. This is
// what the store changes, and shows the test above can fail.
func TestWithoutAStoreARestartBeginsAgain(t *testing.T) {
	b := newBox()
	g := b.guard("")
	refused(g)
	b.advance(6 * 24 * time.Hour)
	b.restart()
	g = b.guard("")
	b.advance(2 * 24 * time.Hour)
	if !refused(g) {
		t.Fatal("a guard with no store remembered across a restart")
	}
}

func TestWallStepDoesNotShortenTheCountWithinABoot(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	b := newBox()
	g := b.guard(store)
	refused(g)
	b.advance(time.Hour)
	b.step(30 * 24 * time.Hour) // the wall clock set forward while the core was down
	b.restart()
	g = b.guard(store)
	if !refused(g) {
		t.Fatal("a wall clock step within the boot brought the 7 days nearer")
	}
}

func TestRebootCountsByTheWallClockThenByTheBootClock(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	b := newBox()
	g := b.guard(store)
	refused(g)
	b.advance(2 * 24 * time.Hour)
	b.reboot(24 * time.Hour) // off for a day: 3 days since the first refusal by the wall clock
	g = b.guard(store)
	b.advance(3 * 24 * time.Hour) // 6 days
	if !refused(g) {
		t.Fatal("accepted at 6 days")
	}
	// Another restart in the new boot counts by the new boot's clock, which the file now carries.
	b.step(20 * 24 * time.Hour) // a wall step in this boot is not counted
	b.restart()
	g = b.guard(store)
	if !refused(g) {
		t.Fatal("a wall step after the reboot brought the 7 days nearer")
	}
	b.advance(25 * time.Hour)
	if refused(g) {
		t.Fatal("not accepted at 7 days")
	}
	// Control: the reboot after 8 days off is accepted at once, as the wall clock says.
	store2 := filepath.Join(t.TempDir(), "clockguard.json")
	c := newBox()
	g2 := c.guard(store2)
	refused(g2)
	c.reboot(8 * 24 * time.Hour)
	g2 = c.guard(store2)
	if refused(g2) {
		t.Fatal("8 days off by the wall clock was not 7 days")
	}
}

func TestAPlaceNoLongerRefusedIsDroppedFromTheStore(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	b := newBox()
	g := b.guard(store)
	refused(g)
	data, _ := os.ReadFile(store)
	if !strings.Contains(string(data), `"audit"`) || !strings.Contains(string(data), "boot-a") {
		t.Fatalf("the refusal was not stored with its boot id: %s", data)
	}
	b.advance(3 * 24 * time.Hour)
	if !g.Allow("audit", 0, 100) { // nothing expires now
		t.Fatal("refused with nothing to cut")
	}
	data, _ = os.ReadFile(store)
	if strings.Contains(string(data), `"audit"`) {
		t.Fatalf("a place that may cut stays in the store: %s", data)
	}
	// So a later refusal counts from its own start.
	b.advance(2 * 24 * time.Hour)
	refused(g)
	b.advance(5 * 24 * time.Hour)
	b.restart()
	g = b.guard(store)
	if !refused(g) {
		t.Fatal("the old refusal's days were counted")
	}
}

func TestAnUnreadableStoreCountsFromNowAndSaysSo(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "clockguard.json")
	os.WriteFile(store, []byte("{not json"), 0o600)
	b := newBox()
	g := b.guard(store)
	if n := g.StoreNote(); !strings.Contains(n, "could not be read") || !strings.Contains(n, "begins again now") {
		t.Fatalf("note %q", n)
	}
	if !refused(g) {
		t.Fatal("did not refuse")
	}
	b.advance(6 * 24 * time.Hour)
	if !refused(g) {
		t.Fatal("accepted early: the count did not begin now")
	}
	b.advance(24 * time.Hour)
	if refused(g) {
		t.Fatal("not accepted 7 days after now")
	}
	// Control: a good store leaves no note.
	good := filepath.Join(dir, "good.json")
	if g2 := b.guard(good); g2.StoreNote() != "" {
		t.Fatalf("note on a store that is simply new: %q", g2.StoreNote())
	}
}

func TestAStoreThatCannotBeWrittenIsSaid(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	os.WriteFile(blocker, []byte("x"), 0o600)
	b := newBox()
	g := b.guard(filepath.Join(blocker, "sub", "clockguard.json"))
	refused(g)
	if n := g.StoreNote(); !strings.Contains(n, "could not be written") {
		t.Fatalf("note %q", n)
	}
}

func TestARecordFromTheFutureCountsAsNothing(t *testing.T) {
	store := filepath.Join(t.TempDir(), "clockguard.json")
	b := newBox()
	g := b.guard(store)
	refused(g)
	b.reboot(0)
	b.wall = b.wall.Add(-100 * 24 * time.Hour) // a wall clock that came up long before the refusal
	g = b.guard(store)
	if !refused(g) {
		t.Fatal("a negative age was taken as time passed")
	}
	// It counts from now, not from a moment after now: 7 days on it is accepted.
	b.advance(week + time.Hour)
	if refused(g) {
		t.Fatal("a record from the future was counted as a time still to come")
	}
}

func (b *box) guardMigrating(store, legacy string) *Guard {
	g := New(func() time.Time { return b.wall }, func() time.Duration { return b.el })
	g.boot = func() (string, float64, bool) { return b.bootID, b.bootClk, true }
	g.Check()
	g.SetStore(store, legacy)
	return g
}

// CGS-1: a file an earlier version left in the config root is read once, written to the state place and removed,
// and its count goes on.
func TestStoreMigratesFromTheConfigRoot(t *testing.T) {
	cfg, state := t.TempDir(), t.TempDir()
	old, nw := filepath.Join(cfg, "clockguard.json"), filepath.Join(state, "clockguard.json")
	b := newBox()
	g := b.guard(old) // the earlier version: the store is in the config root
	refused(g)
	b.advance(6 * 24 * time.Hour)
	b.restart()
	g = b.guardMigrating(nw, old)
	if _, err := os.Stat(nw); err != nil {
		t.Fatalf("the new store was not written: %v", err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("the old store was not removed: %v", err)
	}
	if !refused(g) {
		t.Fatal("accepted at 6 days after the move")
	}
	b.advance(25 * time.Hour)
	if refused(g) {
		t.Fatal("the migrated count was lost: not accepted at 7 days")
	}
	// Control: with no old file to read, the same history begins again.
	c := newBox()
	g2 := c.guard(filepath.Join(cfg, "other.json"))
	refused(g2)
	c.advance(6 * 24 * time.Hour)
	c.restart()
	g2 = c.guardMigrating(filepath.Join(t.TempDir(), "clockguard.json"), filepath.Join(cfg, "absent.json"))
	c.advance(25 * time.Hour)
	if !refused(g2) {
		t.Fatal("a guard with nothing to migrate kept a count")
	}
}

// CGS-1: a config snapshot restore replaces the config root; the store on the state place is not touched, and a
// stale file the restore brings back into the root does not override it.
func TestStoreSurvivesAConfigRestore(t *testing.T) {
	cfg, state := t.TempDir(), t.TempDir()
	legacy, nw := filepath.Join(cfg, "clockguard.json"), filepath.Join(state, "clockguard.json")
	b := newBox()
	g := b.guardMigrating(nw, legacy)
	refused(g)
	b.advance(6 * 24 * time.Hour)
	// The restore: the config root is emptied, then a snapshot from before the first refusal is put back.
	if err := os.RemoveAll(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	b.restart()
	g = b.guardMigrating(nw, legacy)
	if !refused(g) {
		t.Fatal("accepted at 6 days after a restore")
	}
	b.advance(25 * time.Hour)
	if refused(g) {
		t.Fatal("not accepted at 7 days: the restore shortened or lost the count")
	}
	// Control: a store kept in the config root loses the count to the same restore.
	c := newBox()
	g2 := c.guard(legacy)
	refused(g2)
	c.advance(6 * 24 * time.Hour)
	_ = os.RemoveAll(cfg)
	c.restart()
	g2 = c.guard(legacy)
	c.advance(25 * time.Hour)
	if !refused(g2) {
		t.Fatal("a store in the config root survived the restore, so the test cannot fail")
	}
}
