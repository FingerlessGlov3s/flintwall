package dhcpd

import (
	"sync/atomic"
	"testing"
	"time"
)

// A delegation's lookup in Kea's store is made with the lease table's lock free, so a reader
// of the table is not held for as long as Kea takes to answer. Before the change a reader waited out
// the whole lookup (measured here with a 300 ms answer: the reader took the 300 ms); the controls are
// that the lookup still happens exactly once for the message and its answer is used.
func TestStoreLookupDoesNotHoldTheTableLock(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	serverOf := func(int, uint32) string { return "lan" }
	tb := newLeaseTable("", 100, func() time.Time { return now })
	var calls atomic.Int32
	started := make(chan struct{})
	tb.storeRelay = func(Lease) (string, bool) {
		calls.Add(1)
		close(started)
		time.Sleep(300 * time.Millisecond)
		return "2001:db8:ffff::1", true
	}
	done := make(chan struct{})
	go func() {
		tb.apply(pdMsg("leases6_committed", "fe80::bad", "lan0", false), serverOf)
		close(done)
	}()
	<-started
	t0 := time.Now()
	tb.All()
	if d := time.Since(t0); d > 100*time.Millisecond {
		t.Errorf("a reader waited %v for a lookup in Kea's store", d)
	}
	<-done
	if calls.Load() != 1 {
		t.Errorf("the store was asked %d times for one delegation", calls.Load())
	}
	if l := routerOf(t, tb); l.Relay != "2001:db8:ffff::1" || l.Router != "" {
		t.Errorf("the store's answer was not used: %+v", l)
	}
	// A renewal is looked up the same way, and a message of a lease that is not a delegation asks nothing.
	calls.Store(0)
	tb2 := newLeaseTable("", 100, func() time.Time { return now })
	tb2.storeRelay = func(Lease) (string, bool) { calls.Add(1); return "", true }
	tb2.apply(pdMsg("lease6_renew", "fe80::bad", "lan0", false), serverOf)
	if calls.Load() != 1 {
		t.Errorf("a renewal asked the store %d times", calls.Load())
	}
	m := pdMsg("leases6_committed", "fe80::bad", "lan0", false)
	m.Env["LEASES6_AT0_TYPE"] = "IA_NA"
	calls.Store(0)
	tb2.apply(m, serverOf)
	if calls.Load() != 0 {
		t.Errorf("an address lease asked the store %d times", calls.Load())
	}
}
