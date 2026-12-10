//go:build linux

package clockguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The same rules against the box's real boot id and boot clock (the lab runs this): the files are written by
// hand with times set 8 and 3 days back, which a lab cannot wait for. The wall and elapsed clocks are the test's.
func TestStoreWithTheRealBootClock(t *testing.T) {
	id, clk, ok := BootNow()
	if !ok {
		t.Skip("no boot id or boot clock here")
	}
	wall := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	write := func(rec placeRec) string {
		p := filepath.Join(t.TempDir(), "clockguard.json")
		b, _ := json.Marshal(storeFile{Places: map[string]placeRec{"audit": rec}})
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	g := func(store string) *Guard {
		x := New(func() time.Time { return wall }, func() time.Duration { return 0 })
		x.Check()
		x.SetStore(store)
		return x
	}
	// This boot's record, first refused 8 days ago by the boot clock (the wall time written is a day ago, and
	// is not what counts): accepted. The record's boot clock second may be negative, as it is for a carried count.
	old := placeRec{First: wall.Add(-24 * time.Hour), BootID: id, BootClock: clk - (8 * 24 * time.Hour).Seconds()}
	if !g(write(old)).Allow("audit", 90, 100) {
		t.Error("a record 8 days old by this boot's clock was not accepted")
	}
	// Control: 3 days old by the boot clock, but 30 days by the wall clock: still refused, the wall clock does not count within a boot.
	young := placeRec{First: wall.Add(-30 * 24 * time.Hour), BootID: id, BootClock: clk - (3 * 24 * time.Hour).Seconds()}
	if g(write(young)).Allow("audit", 90, 100) {
		t.Error("the wall clock counted within the boot")
	}
	// Another boot's record counts by the wall clock: 8 days old is accepted, 3 days is not.
	other := placeRec{First: wall.Add(-8 * 24 * time.Hour), BootID: "another-boot", BootClock: 1e9}
	if !g(write(other)).Allow("audit", 90, 100) {
		t.Error("an earlier boot's record 8 days old by the wall clock was not accepted")
	}
	other.First = wall.Add(-3 * 24 * time.Hour)
	if g(write(other)).Allow("audit", 90, 100) {
		t.Error("an earlier boot's record 3 days old was accepted")
	}
}
