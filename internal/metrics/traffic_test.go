package metrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clock is a test clock moved by hand.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

var t0 = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

// feed adds one sample a second from c's time for n seconds, rx and tx from f.
func feed(s *Store, c *clock, name string, n int, f func(i int) (uint64, uint64)) {
	for i := 0; i < n; i++ {
		rx, tx := f(i)
		s.Add(name, c.t, rx, tx)
		c.t = c.t.Add(time.Second)
	}
}

// last gives the newest non-nil interval of a column, and its index.
func last(col []*float64) (float64, int) {
	for i := len(col) - 1; i >= 0; i-- {
		if col[i] != nil {
			return *col[i], i
		}
	}
	return -1, -1
}

// The layout fits the header's fields: the tests read it so a tier changed past uint16 fails here.
func TestTiersFitTheHeader(t *testing.T) {
	for _, tr := range Tiers {
		if tr.Res/time.Second > 65535 || tr.Slots > 65535 || tr.Res%time.Second != 0 {
			t.Fatalf("tier %v does not fit the header", tr)
		}
	}
	if Tiers[0].Res != time.Minute || time.Duration(Tiers[0].Slots)*Tiers[0].Res != 48*time.Hour ||
		Tiers[1].Res != 5*time.Minute || time.Duration(Tiers[1].Slots)*Tiers[1].Res != 30*24*time.Hour {
		t.Fatalf("the tiers are not D-10's: %v", Tiers)
	}
}

// A minute of 1000 bit/s then a minute of 3000 is two 1-minute intervals of those averages, and one 5-minute interval
// of their average with the peak; the expected values come from the samples, not from the store.
func TestAveragesAndPeaksByTier(t *testing.T) {
	c := &clock{t: t0}
	s := Open("", c.now)
	feed(s, c, "ether1", 60, func(int) (uint64, uint64) { return 1000, 10 })
	feed(s, c, "ether1", 60, func(i int) (uint64, uint64) {
		if i == 30 {
			return 9000, 10 // one peak second
		}
		return 2864, 10 // so the minute's average is (59*2864 + 9000) / 60 = 2966.27
	})
	got := s.Query("ether1", Ranges[0]) // 1h at 1 minute
	if got.Resolution != 60 || len(got.Time) != 60 {
		t.Fatalf("resolution %d, %d intervals", got.Resolution, len(got.Time))
	}
	// The newest interval is the one still open, now (10:02) with nothing in it; 10:01 and 10:00 are full.
	n := len(got.Time)
	if got.Time[n-1] != t0.Add(2*time.Minute).Unix() || got.Rx[n-1] != nil {
		t.Fatalf("the open interval: time %d rx %v", got.Time[n-1], got.Rx[n-1])
	}
	if got.Rx[n-3] == nil || *got.Rx[n-3] != 1000 || got.Seconds[n-3] != 60 {
		t.Fatalf("10:00 is %v over %d s, want 1000 over 60", got.Rx[n-3], got.Seconds[n-3])
	}
	want := (59*2864.0 + 9000) / 60
	if got.Rx[n-2] == nil || abs(*got.Rx[n-2]-want) > 0.01 || *got.RxMax[n-2] != 9000 {
		t.Fatalf("10:01 avg %v max %v, want %v and 9000", deref(got.Rx[n-2]), deref(got.RxMax[n-2]), want)
	}
	// The 5-minute tier: 10:00 to 10:05 is still open, and holds both minutes.
	wk := s.Query("ether1", Ranges[2])
	v, i := last(wk.Rx)
	if wk.Resolution != 300 || i != len(wk.Time)-1 || abs(v-(1000*60+want*60)/120) > 0.01 || *wk.RxMax[i] != 9000 || wk.Seconds[i] != 120 {
		t.Fatalf("5-minute tier: %v at %d (of %d), max %v, %d s", v, i, len(wk.Time), wk.RxMax[i], wk.Seconds[i])
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// A gap is nil, never zero: an hour with nothing recorded between two readings shows as gaps. The control is a
// zero rate, which is a value.
func TestAGapIsNotZero(t *testing.T) {
	c := &clock{t: t0}
	s := Open("", c.now)
	feed(s, c, "wan0", 60, func(int) (uint64, uint64) { return 0, 0 })
	c.t = c.t.Add(30 * time.Minute)
	feed(s, c, "wan0", 61, func(int) (uint64, uint64) { return 500, 500 })
	got := s.Query("wan0", Ranges[0])
	var zero, gaps, vals int
	for i := range got.Time {
		switch {
		case got.Rx[i] == nil:
			gaps++
		case *got.Rx[i] == 0:
			zero++
		default:
			vals++
		}
	}
	if zero != 1 || vals != 2 || gaps != 57 {
		t.Fatalf("zero %d, values %d, gaps %d; want 1, 2 (one full, one open) and 57", zero, vals, gaps)
	}
	if unknown := s.Query("nope", Ranges[0]); unknown.Known || len(unknown.Time) != 60 {
		t.Fatalf("an unknown interface: %+v", unknown.Known)
	}
}

// A slot written a lap ago (48 hours and a minute) is not read as now's: the ring's interval number decides.
func TestAnOldLapIsAGap(t *testing.T) {
	c := &clock{t: t0}
	s := Open("", c.now)
	feed(s, c, "ether1", 61, func(int) (uint64, uint64) { return 7, 7 })
	c.t = t0.Add(48 * time.Hour).Add(30 * time.Second)
	got := s.Query("ether1", Ranges[1]) // 24h
	for i := range got.Time {
		if got.Rx[i] != nil {
			t.Fatalf("interval %d (%s) reads %v from the last lap", i, time.Unix(got.Time[i], 0).UTC(), *got.Rx[i])
		}
	}
	// Control: one lap less, the same slot is today's and is read.
	c.t = t0.Add(2 * time.Minute)
	if v, _ := last(s.Query("ether1", Ranges[1]).Rx); v != 7 {
		t.Fatalf("control: %v", v)
	}
}

// Flushed history survives a restart, and only the changed buckets are written after the first flush.
func TestFlushAndReload(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: t0}
	s := Open(dir, c.now)
	if s.Kept() != "disk" || s.Note() != "" {
		t.Fatalf("kept %s note %q", s.Kept(), s.Note())
	}
	feed(s, c, "2001:db8-tunnel", 125, func(i int) (uint64, uint64) { return uint64(i), 4 })
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, fileName("2001:db8-tunnel")))
	if err != nil || fi.Size() != fileSize() {
		t.Fatalf("file: %v %v", fi, err)
	}
	before := s.Query("2001:db8-tunnel", Ranges[0])
	r := Open(dir, c.now)
	after := r.Query("2001:db8-tunnel", Ranges[0])
	// The two closed minutes come back exactly; the open one was never written, so it is a gap after the restart.
	n := len(before.Time)
	for _, i := range []int{n - 3, n - 2} {
		if before.Rx[i] == nil || after.Rx[i] == nil || *before.Rx[i] != *after.Rx[i] || *before.TxMax[i] != *after.TxMax[i] {
			t.Fatalf("interval %d: before %v after %v", i, before.Rx[i], after.Rx[i])
		}
	}
	if before.Rx[n-1] == nil || after.Rx[n-1] != nil {
		t.Fatalf("the open interval: before %v after %v", before.Rx[n-1], after.Rx[n-1])
	}
	// A stop closes the open intervals first, and a start part way through the same interval joins it.
	s.closeOpen()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r = Open(dir, c.now)
	feed(r, c, "2001:db8-tunnel", 10, func(int) (uint64, uint64) { return 1000, 4 })
	r.closeOpen()
	got := r.Query("2001:db8-tunnel", Ranges[0])
	i := len(got.Time) - 1
	// 10:02:00 to :04 were 120..124 (avg 122) and :05 to :14 were 1000: (5*122 + 10*1000) / 15.
	if got.Seconds[i] != 15 || abs(*got.Rx[i]-(5*122.0+10*1000)/15) > 0.01 {
		t.Fatalf("joined interval: %d s, %v", got.Seconds[i], *got.Rx[i])
	}
}

// A file that is not ours is set aside and said, not read as data; the control is a good file beside it.
func TestABadFileIsSetAsideAndSaid(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: t0}
	s := Open(dir, c.now)
	feed(s, c, "good0", 61, func(int) (uint64, uint64) { return 1, 1 })
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	bad := fileName("bad0")
	if err := os.WriteFile(filepath.Join(dir, bad), []byte("not a history"), 0o600); err != nil {
		t.Fatal(err)
	}
	// One of the right size with another layout's header is not read either.
	other := fileName("bad1")
	if err := os.WriteFile(filepath.Join(dir, other), make([]byte, fileSize()), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Open(dir, c.now)
	if !strings.Contains(r.Note(), bad) || !strings.Contains(r.Note(), other) {
		t.Fatalf("note %q does not name %s and %s", r.Note(), bad, other)
	}
	if _, err := os.Stat(filepath.Join(dir, bad+".bad")); err != nil {
		t.Fatalf("not set aside: %v", err)
	}
	if names := r.Names(); len(names) != 1 || names[0] != "good0" {
		t.Fatalf("names %v", names)
	}
}

// An interface with nothing in 30 days is dropped at the start, with its file; one with a recent interval stays.
func TestAGoneInterfaceAgesOut(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: t0}
	s := Open(dir, c.now)
	feed(s, c, "veth-old", 400, func(int) (uint64, uint64) { return 1, 1 })
	c.t = t0.Add(20 * 24 * time.Hour)
	feed(s, c, "veth-new", 400, func(int) (uint64, uint64) { return 1, 1 })
	s.closeOpen()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	c.t = t0.Add(31 * 24 * time.Hour)
	r := Open(dir, c.now)
	if names := r.Names(); len(names) != 1 || names[0] != "veth-new" {
		t.Fatalf("names %v", names)
	}
	if _, err := os.Stat(filepath.Join(dir, fileName("veth-old"))); !os.IsNotExist(err) {
		t.Fatalf("the old file is still there: %v", err)
	}
}

// Without a directory the history is memory only, and says so.
func TestMemoryOnlySaysSo(t *testing.T) {
	s := Open("", nil)
	if s.Kept() != "memory" || !strings.Contains(s.Note(), "memory only") {
		t.Fatalf("kept %s note %q", s.Kept(), s.Note())
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
}
