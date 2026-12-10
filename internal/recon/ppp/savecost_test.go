package ppp

import (
	"log/slog"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// What one write of the PPP record costs with the history full (1,000 sessions of a client),
// which is what a log line that changes the saved attempt used to pay. Reported, with a bound loose
// enough for a slow disk, so that the cost the finding names is a number in the repo.
func TestSavingAFullRecordCost(t *testing.T) {
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Subsystem{o: Options{Log: slog.New(slog.DiscardHandler)}, rt: wan.New(nil, nil, nil), dir: dir, clients: map[string]*client{}}
	if _, err := dir.Load(recordFile, &s.rec); err != nil {
		t.Fatal(err)
	}
	rec := s.rec.client("c1", "wan0")
	for i := 0; i < HistoryLimit; i++ {
		rec.History = append(rec.History, Session{Client: "wan0", Started: time.Unix(1_800_000_000+int64(i)*60, 0), Ended: time.Unix(1_800_000_050+int64(i)*60, 0),
			EndReason: "peer ended the session", LocalAddress: "198.51.100.10", RemoteAddress: "198.51.100.1", LocalIfID: "::1", ACName: "concentrator-" + strconv.Itoa(i),
			ACMAC: "02:00:00:00:00:01", ServiceName: "svc", SessionID: i, AuthMethod: "chap", MTU: 1492, MRU: 1492, RxByte: 1 << 30, TxByte: 1 << 28})
	}
	const n = 20
	t0 := time.Now()
	for i := 0; i < n; i++ {
		s.save()
	}
	per := time.Since(t0) / n
	t.Logf("one write of a record with %d sessions: %v", HistoryLimit, per)
	if per > 2*time.Second {
		t.Errorf("a write takes %v", per)
	}
}

// A peer that renegotiates for ever changes the attempt on every poll, and the record is
// written once a second at most, not for each change. 100 changes inside two seconds of the clock
// make 3 writes or fewer; the control is the same changes with a second between each, which are each
// written, and a forced save, which is never held back.
func TestARenegotiatingPeerDoesNotMakeAWriteForEachPoll(t *testing.T) {
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s := &Subsystem{o: Options{Log: slog.New(slog.DiscardHandler)}, rt: wan.New(nil, nil, func() time.Time { return now }), dir: dir, clients: map[string]*client{}}
	if _, err := dir.Load(recordFile, &s.rec); err != nil {
		t.Fatal(err)
	}
	c := &client{spec: takeSpec, att: NewAttempt(KindPPPoE)}
	change := func(i int) {
		s.mu.Lock()
		c.att.IPCP = "req-sent-" + strconv.Itoa(i) // any change of what the log has said
		s.mu.Unlock()
		s.keepAttempt(c, int64(i), false)
	}
	for i := 0; i < 100; i++ {
		change(i)
		now = now.Add(20 * time.Millisecond)
	}
	if c.attSaves < 1 || c.attSaves > 3 {
		t.Errorf("100 changes in 2 s made %d writes, want 1 to 3", c.attSaves)
	}
	before := c.attSaves
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		change(1000 + i)
	}
	if c.attSaves-before != 5 {
		t.Errorf("5 changes a second apart made %d writes, want 5", c.attSaves-before)
	}
	// A change after a held-back one is written when a second has passed: the record ends at the last change.
	now = now.Add(time.Second)
	s.keepAttempt(c, 2000, false)
	if got := s.rec.client(takeSpec.ID, takeSpec.Name).Att; got == nil || got.IPCP != "req-sent-1004" {
		t.Errorf("the saved attempt is %+v, want the last change", got)
	}
	change(3000) // written now, so the last write is this instant
	n := c.attSaves
	s.keepAttempt(c, 2001, true)
	if c.attSaves != n+1 {
		t.Errorf("a forced save was held back")
	}
}
