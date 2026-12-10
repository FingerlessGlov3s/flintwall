package login

import (
	"testing"
	"time"
)

// A rescue shell that ran with rescue.log unwritable leaves a held record the core takes into the
// audit log when it is back (A-1001). Taken once: a second take is empty. Control: nothing held is
// an empty take.
func TestRescueShellRecordsAreHeldAndTakenOnce(t *testing.T) {
	dir := t.TempDir()
	if recs, _, err := TakeRescueShells(dir); err != nil || len(recs) != 0 {
		t.Fatalf("control: %v %v", recs, err)
	}
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	for _, u := range []string{"alice", "bob"} {
		if err := RecordRescueShell(dir, RescueRecord{Time: at, User: u, UID: 2001, Error: "no space left on device"}); err != nil {
			t.Fatal(err)
		}
	}
	recs, done, err := TakeRescueShells(dir)
	if err != nil || len(recs) != 2 || recs[0].User != "alice" || recs[1].User != "bob" || recs[0].Error != "no space left on device" || !recs[0].Time.Equal(at) {
		t.Fatalf("taken: %+v %v", recs, err)
	}
	// Not removed until done: a crash repeats, never loses.
	again, _, err := TakeRescueShells(dir)
	if err != nil || len(again) != 2 {
		t.Errorf("before done, a second take: %+v %v", again, err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if left, _, err := TakeRescueShells(dir); err != nil || len(left) != 0 {
		t.Errorf("after done: %+v %v", left, err)
	}
}
