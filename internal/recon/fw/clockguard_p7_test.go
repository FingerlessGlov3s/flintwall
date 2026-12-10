package fw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
)

// A clock stepped forward past the retention neither moves the connection log on (which
// replaces its older file), nor removes the older file, nor drops the records in memory; the same time
// passing does all three. Each is read for itself: the older file's own content and the file being
// written are looked at, as well as the records in memory. The control and the step run the same code
// with the same distance, and an older file is there before either.
func TestConnLogRetentionIsHeldAfterAForwardClockStep(t *testing.T) {
	type outcome struct {
		olderKept, rotated bool
		records            int
	}
	run := func(step bool) outcome {
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		var el time.Duration
		c := newTestLog(t, &now)
		c.o.Guard = clockguard.New(func() time.Time { return now }, func() time.Duration { return el })
		c.o.Guard.Check()
		helperSent(c, now, 1)
		older := filepath.Join(c.dir, "connection.0.jsonl")
		if err := os.WriteFile(older, []byte("older"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(older, now, now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(48 * time.Hour) // far past the 10 hour retention
		if !step {
			el += 48 * time.Hour
		}
		c.Prune()
		var o outcome
		data, err := os.ReadFile(older)
		o.olderKept = err == nil && string(data) == "older"
		// Moved on: the file being written went to the older one's name, so the older one holds its record.
		o.rotated = err == nil && strings.Contains(string(data), `"sequence":1`)
		o.records = len(c.Records(Filter{}))
		return o
	}
	if o := run(false); o.olderKept || !o.rotated || o.records != 0 {
		t.Errorf("control: time passing left the older file %v, moved the log on %v, left %d records; want gone, moved on, none", o.olderKept, o.rotated, o.records)
	}
	o := run(true)
	if !o.olderKept {
		t.Error("a forward step removed or replaced the older file")
	}
	if o.rotated {
		t.Error("a forward step moved the log on")
	}
	if o.records != 1 {
		t.Errorf("a forward step left %d records in memory, want the 1 it held", o.records)
	}
}
