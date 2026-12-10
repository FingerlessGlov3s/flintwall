package replica

import (
	"context"
	"testing"
	"time"
)

// The stream's tables have limits: past them a new key is turned away and counted, what is
// held stays (the control), and a key already held is still updated. The send queue drops its oldest.
func TestRuntimeTablesAreBounded(t *testing.T) {
	oh, op := maxHeld, maxPending
	maxHeld, maxPending = 100, 50
	defer func() { maxHeld, maxPending = oh, op }()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	r := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	var es []Entry
	for i := 0; i < 150; i++ {
		es = append(es, Entry{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(i + 1), Expires: now.Add(time.Hour)})
	}
	r.Receive(context.Background(), es)
	r.mu.Lock()
	n := len(r.held)
	_, first := r.held["alias-entry/"+aliasKeyN(0)]
	_, last := r.held["alias-entry/"+aliasKeyN(149)]
	r.mu.Unlock()
	if n != 100 || !first || last {
		t.Errorf("held %d (want 100), the first kept %v (want true), the last kept %v (want false)", n, first, last)
	}
	if got := r.Unkept()["alias-entry"]; got != 50 {
		t.Errorf("unkept %d, want 50", got)
	}
	// A key already held still takes a newer value.
	r.Receive(context.Background(), []Entry{{Class: "alias-entry", Key: aliasKeyN(0), Epoch: 1, Revision: 500, Value: []byte("new"), Expires: now.Add(time.Hour)}})
	r.mu.Lock()
	v := string(r.held["alias-entry/"+aliasKeyN(0)].Value)
	r.mu.Unlock()
	if v != "new" {
		t.Errorf("a held key wasn't updated: %q", v)
	}
	// The send queue: 120 local changes into a queue of 50 keeps the newest 50.
	s := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	for i := 0; i < 120; i++ {
		s.Put("alias-entry", aliasKeyN(i), nil, now.Add(time.Hour))
	}
	s.mu.Lock()
	m := len(s.pending)
	s.mu.Unlock()
	if m > 50 {
		t.Errorf("the send queue holds %d, want at most 50", m)
	}
	if s.Lag()["alias-entry"] != m {
		t.Errorf("lag %d but %d queued", s.Lag()["alias-entry"], m)
	}
}
