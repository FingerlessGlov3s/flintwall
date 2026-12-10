package dhcpd

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

// What the journal holds, after any run of changes and flushes, reads back as the table and its
// history, both families. Between flushes only the journal grows; past its limit a new base
// is written and the journal goes. A journal the base has already taken, left by a crash, is not
// replayed over it, and a line cut short ends the replay without losing what is before it.
func TestJournalReplaysToTheSameTable(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	tb.saveEvery = time.Hour
	same := func(when string) {
		t.Helper()
		re := newLeaseTable(dir, 100, func() time.Time { return now })
		if !slices.Equal(keysOf(re.All()), keysOf(tb.All())) || !reflect.DeepEqual(re.All(), tb.All()) {
			t.Fatalf("%s: the leases after a restart differ:\n got %v\nwant %v", when, keysOf(re.All()), keysOf(tb.All()))
		}
		if !reflect.DeepEqual(re.History(), tb.History()) {
			t.Fatalf("%s: the history after a restart differs: %d rows, want %d", when, len(re.History()), len(tb.History()))
		}
	}
	for i := 0; i < 30; i++ {
		tb.apply(bindMsg4(i, now), serverOf)
	}
	tb.flush()
	same("the first write")
	if _, err := os.Stat(filepath.Join(dir, "dhcp-leases.json.journal")); err == nil {
		t.Error("a journal beside a base just written")
	}
	// Renewals, releases and new leases, flushed one change at a time: the journal, not the base.
	st0, _ := os.Stat(filepath.Join(dir, "dhcp-leases.json"))
	for i := 0; i < 10; i++ {
		now = now.Add(time.Minute)
		tb.apply(bindMsg4(i, now), serverOf)
		gone := tb.All()[i+10].Address
		tb.mu.Lock()
		tb.removeLocked(4, gone, "released")
		tb.mu.Unlock()
		tb.flush()
		same("a change")
	}
	st1, _ := os.Stat(filepath.Join(dir, "dhcp-leases.json"))
	if st0.ModTime() != st1.ModTime() || st0.Size() != st1.Size() {
		t.Error("the base was rewritten for a few changes")
	}
	j, err := os.Stat(filepath.Join(dir, "dhcp-leases.json.journal"))
	if err != nil || j.Size() == 0 {
		t.Fatalf("no journal after changes: %v", err)
	}
	// A line cut short by a crash: what is before it is read, and the next flush makes a new base.
	f, _ := os.OpenFile(filepath.Join(dir, "dhcp-leases.json.journal"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"q":999,"l":{"family":4,"addr`)
	f.Close()
	re := newLeaseTable(dir, 100, func() time.Time { return now })
	if !slices.Equal(keysOf(re.All()), keysOf(tb.All())) {
		t.Errorf("a cut line lost what was before it: %v", keysOf(re.All()))
	}
	re.saveEvery = time.Hour
	re.apply(bindMsg4(77, now), serverOf)
	re.flush()
	if _, err := os.Stat(filepath.Join(dir, "dhcp-leases.json.journal")); err == nil {
		t.Error("the cut journal was kept after a new base")
	}
	tb = re
	same("after the new base")
}

// A journal the base already holds is not replayed over it: a lease released after the journal's
// line must not come back.
func TestJournalLeftByACrashIsNotReplayedOverANewBase(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	tb := newLeaseTable(dir, 100, func() time.Time { return now })
	tb.saveEvery = time.Hour
	tb.apply(bindMsg4(1, now), serverOf)
	tb.flush()
	tb.apply(bindMsg4(2, now), serverOf)
	tb.flush()
	old, err := os.ReadFile(filepath.Join(dir, "dhcp-leases.json.journal"))
	if err != nil {
		t.Fatal(err)
	}
	gone := tb.All()[1].Address
	tb.mu.Lock()
	tb.removeLocked(4, gone, "released")
	tb.baseOK = false // the next write is a base
	tb.mu.Unlock()
	tb.mu.Lock()
	tb.dirty = true
	tb.mu.Unlock()
	tb.flush()
	// The crash: the new base is there and the old journal was not removed.
	os.WriteFile(filepath.Join(dir, "dhcp-leases.json.journal"), old, 0o600)
	re := newLeaseTable(dir, 100, func() time.Time { return now })
	if got, want := keysOf(re.All()), keysOf(tb.All()); !slices.Equal(got, want) || len(want) != 1 {
		t.Errorf("after a crash between the base and the journal's removal: %v, want %v", got, want)
	}
}

// The state file's write rate: at 100,000 leases, one renewal costs its line, not the table. The
// before figure, 31 MiB for a renewal, is the whole table written.
func TestJournalWriteIsOneRenewalNotTheTable(t *testing.T) {
	if testing.Short() {
		t.Skip("100,000 leases")
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	dir := t.TempDir()
	tb, _ := scaleTable(t, 100000)
	tb.file = filepath.Join(dir, "dhcp-leases.json")
	tb.saveEvery = time.Hour
	tb.mu.Lock()
	tb.dirty = true
	tb.mu.Unlock()
	start := time.Now()
	tb.flush()
	base, _ := os.Stat(tb.file)
	t.Logf("the base: %d bytes in %v", base.Size(), time.Since(start))
	l := tb.view()[5000]
	l.Renewals++
	l.CLTT = now.Add(time.Minute)
	tb.mu.Lock()
	tb.setLocked(l)
	tb.dirty = true
	tb.mu.Unlock()
	start = time.Now()
	tb.flush()
	j, err := os.Stat(tb.file + ".journal")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("one renewal: %d bytes in %v", j.Size(), time.Since(start))
	if j.Size() > 4096 || base.Size() < 10<<20 {
		t.Errorf("a renewal wrote %d bytes against a base of %d", j.Size(), base.Size())
	}
}
