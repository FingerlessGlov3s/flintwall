package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failSyncOnce makes the next directory sync fail, and gives the hook back at the end of the test.
func failSyncOnce(t *testing.T) {
	t.Helper()
	old := syncDir
	armed := true
	syncDir = func(dir string) error {
		if armed {
			armed = false
			return errors.New("injected: the directory sync failed")
		}
		return old(dir)
	}
	t.Cleanup(func() { syncDir = old })
}

// A directory sync that fails at a seal leaves the sealed segment in the list and the
// counters moved, so the next seal does not rename the new file over it. Control: the same run with
// no failure holds the same number of segments.
func TestAFailedSyncAtASealLosesNoSegment(t *testing.T) {
	run := func(fail bool) (int, *Audit, string) {
		dir := t.TempDir()
		clk := &segClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
		a, err := OpenAudit(dir, clk.now)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		a.SetSegmentSize(2000)
		if fail {
			failSyncOnce(t)
		}
		errs := 0
		for i := 1; i <= 80; i++ {
			clk.t = clk.t.Add(time.Hour)
			if err := a.Append(AuditEntry{Event: "config.set", User: "alice", Result: "success", Detail: strings.Repeat("x", 100)}); err != nil {
				errs++
			}
		}
		return errs, a, dir
	}
	_, ac, dc := run(false)
	want := sealedCount(t, dc)
	errs, a, dir := run(true)
	if errs == 0 {
		t.Fatal("the injected failure did not reach an append")
	}
	if got := sealedCount(t, dir); got != want {
		t.Errorf("%d segments on disk, the control has %d", got, want)
	}
	if b, err := a.Verify(); err != nil || b != nil {
		t.Errorf("the chain after a failed sync: %v %+v", b, err)
	}
	// Every entry is still readable, with none lost to an overwritten segment.
	ec, _ := ac.Read(0, 0)
	e, _ := a.Read(0, 0)
	if len(e) != len(ec)-errs { // the append that met the failure was refused, which is all that is missing
		t.Errorf("%d entries read, the control reads %d with %d refused", len(e), len(ec), errs)
	}
}

// A record whose directory sync failed is not left on disk, so a restart does not find a
// commit in flight that its author was told was rejected. Control: the next append is revision 1 and
// is kept.
func TestAFailedSyncLeavesNoRecordBehind(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := func() *Record {
		return &Record{Time: time.Now().UTC(), Author: "t", Source: "t", Diff: json.RawMessage("[]"), Snapshot: json.RawMessage("{}")}
	}
	failSyncOnce(t)
	if err := l.Append(rec()); err == nil {
		t.Fatal("the injected failure did not reach the append")
	}
	if ents, _ := filepath.Glob(filepath.Join(dir, "*.commit.json")); len(ents) != 0 {
		t.Errorf("a record file is left on disk: %v", ents)
	}
	l2, err := OpenLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, inflight := l2.InFlight(); inflight {
		t.Error("a restart finds a commit in flight")
	}
	if err := l.Append(rec()); err != nil {
		t.Fatalf("the next append: %v", err)
	}
	if r, err := l.Record(1); err != nil || r.Rev != 1 {
		t.Errorf("revision 1: %v %+v", err, r)
	}
}

// A prune by age that would take most of the sealed segments takes none and says so. The
// control is a prune that takes one, which goes.
func TestPruneByAgeRefusesToTakeMostOfTheLog(t *testing.T) {
	a, dir, clk := segLog(t, 60)
	before := sealedCount(t, dir)
	if before < 4 {
		t.Fatalf("%d segments", before)
	}
	res, err := a.Prune(40*time.Hour, 0)
	if err != nil || res.Segments < 1 || res.Segments*2 > before || res.AgeRefused {
		t.Fatalf("control: %+v %v", res, err)
	}
	clk.t = clk.t.Add(365 * 24 * time.Hour)
	left := sealedCount(t, dir)
	res, err = a.Prune(40*time.Hour, 0)
	if err != nil || res.Segments != 0 || !res.AgeRefused {
		t.Errorf("a year ahead: %+v %v", res, err)
	}
	if got := sealedCount(t, dir); got != left {
		t.Errorf("%d segments left of %d", got, left)
	}
}
