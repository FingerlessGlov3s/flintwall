package replica

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu  sync.Mutex
	got map[string]string
}

func (s *sink) Put(_ context.Context, e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got[e.Key] = string(e.Value)
	return nil
}
func (s *sink) Delete(_ context.Context, e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.got, e.Key)
	return nil
}
func (s *sink) has(k string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.got[k]
	return v, ok
}

// Last write wins by (epoch, revision); a tombstone beats an older write; an expired entry isn't
// put; the rate holds back the rest; lag counts what's waiting.
func TestRuntimeRules(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	epoch := 1
	src := NewRuntime(func() int { return epoch }, func() time.Time { return now })
	dst := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	s := &sink{got: map[string]string{}}
	dst.Handle("alias-entry", s)
	src.Rate = 2
	src.Put("alias-entry", "blocked:192.0.2.9", []byte("a"), now.Add(time.Hour))
	src.Put("alias-entry", "blocked:2001:db8::9", []byte("b"), now.Add(time.Hour))
	src.Put("alias-entry", "blocked:192.0.2.10", []byte("c"), now.Add(-time.Second)) // already expired
	if l := src.Lag()["alias-entry"]; l != 3 {
		t.Fatalf("lag %d", l)
	}
	first := src.Take()
	if len(first) != 2 || len(src.Take()) != 0 {
		t.Fatalf("the rate: %d then more", len(first))
	}
	now = now.Add(time.Second)
	rest := src.Take()
	ctx := context.Background()
	if _, err := dst.Receive(ctx, append(first, rest...)); err != nil {
		t.Fatal(err)
	}
	if v, ok := s.has("blocked:2001:db8::9"); !ok || v != "b" {
		t.Error("the IPv6 entry didn't arrive")
	}
	if _, ok := s.has("blocked:192.0.2.10"); ok {
		t.Error("an expired entry was put")
	}
	// An older write after a newer one is ignored; a tombstone wins over the write before it.
	newer := Entry{Class: "alias-entry", Key: "k", Value: []byte("new"), Epoch: 1, Revision: 10}
	older := Entry{Class: "alias-entry", Key: "k", Value: []byte("old"), Epoch: 1, Revision: 5}
	dst.Receive(ctx, []Entry{newer, older})
	if v, _ := s.has("k"); v != "new" {
		t.Errorf("an older write won: %q", v)
	}
	acks, _ := dst.Receive(ctx, []Entry{{Class: "alias-entry", Key: "k", Epoch: 1, Revision: 11, Deleted: true}, older})
	if _, ok := s.has("k"); ok || len(acks) != 1 {
		t.Errorf("the tombstone: still there %v, acks %v", ok, acks)
	}
	// The epoch doesn't decide: the higher revision does, whichever box's epoch is higher.
	dst.Receive(ctx, []Entry{{Class: "alias-entry", Key: "e", Value: []byte("2"), Epoch: 2, Revision: 1}, {Class: "alias-entry", Key: "e", Value: []byte("1"), Epoch: 1, Revision: 99}})
	if v, _ := s.has("e"); v != "1" {
		t.Errorf("revision: %q", v)
	}
	if h := dst.Held("alias-entry"); len(h) == 0 {
		t.Error("nothing held")
	}
}

// After a failover the new active's writes win on its peer, though the epoch hasn't moved and the
// old active's clock and counter are far ahead: a box's revisions pass every one it has seen (A-650).
// Remove sends a tombstone without waiting, and only for something held.
func TestRuntimeFailoverWritesWin(t *testing.T) {
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	ahead, behind := t0.Add(time.Hour), t0
	a := NewRuntime(func() int { return 1 }, func() time.Time { return ahead })
	b := NewRuntime(func() int { return 1 }, func() time.Time { return behind })
	sa, sb := &sink{got: map[string]string{}}, &sink{got: map[string]string{}}
	a.Handle("dhcp4-lease", sa)
	b.Handle("dhcp4-lease", sb)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		a.Put("dhcp4-lease", "192.0.2.50", []byte("a"), time.Time{})
	}
	a.Put("dhcp6-lease", "2001:db8::50", []byte("a6"), time.Time{})
	b.Receive(ctx, a.Take())
	// B takes over and renews the lease to another client; its clock is an hour behind A's.
	b.Put("dhcp4-lease", "192.0.2.50", []byte("b"), time.Time{})
	b.Remove("dhcp6-lease", "2001:db8::50")
	b.Remove("dhcp6-lease", "2001:db8::99") // never held: nothing to send
	out := b.Take()
	if len(out) != 2 {
		t.Fatalf("B sent %d entries, want the put and one tombstone", len(out))
	}
	if _, err := a.Receive(ctx, out); err != nil {
		t.Fatal(err)
	}
	if v, _ := sa.has("192.0.2.50"); v != "b" {
		t.Errorf("the new active's write lost on the old active: %q", v)
	}
	if h := a.Held("dhcp6-lease"); len(h) != 0 {
		t.Errorf("the IPv6 lease B removed is still held on A: %v", h)
	}
}

// A delete waits for the standby's ack, and gives up after the timeout.
func TestRuntimeDeleteWaitsForAck(t *testing.T) {
	src := NewRuntime(func() int { return 1 }, nil)
	dst := NewRuntime(func() int { return 1 }, nil)
	dst.Handle("wg-peer", &sink{got: map[string]string{}})
	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- src.Delete(ctx, "wg-peer", "pubkey", 2*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	acks, _ := dst.Receive(ctx, src.Take())
	src.Acked(acks)
	if err := <-done; err != nil {
		t.Fatalf("an acked delete: %v", err)
	}
	if err := src.Delete(ctx, "wg-peer", "other", 100*time.Millisecond); !errors.Is(err, ErrNoAck) {
		t.Fatalf("an unacked delete: %v", err)
	}
}

// Over the pair's real channel: an entry put on A arrives in B's sink, and a delete is acked.
func TestRuntimeOverThePair(t *testing.T) {
	p := newPair(t, good, goodA)
	s := &sink{got: map[string]string{}}
	p.rb.Runtime.Handle("dhcp4-lease", s)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	p.ra.Runtime.Put("dhcp4-lease", "192.0.2.50", []byte(`{"mac":"02:00:00:00:00:01"}`), time.Now().Add(time.Hour))
	eventually(t, "the lease reaches B", func() bool { _, ok := s.has("192.0.2.50"); return ok })
	if err := p.ra.Runtime.Delete(context.Background(), "dhcp4-lease", "192.0.2.50", 10*time.Second); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := s.has("192.0.2.50"); ok {
		t.Error("the lease stayed on B")
	}
}

// (a): a delete that gives up, or is cancelled, leaves no ack channel behind. Control: while it
// waits, one is registered.
func TestRuntimeDeleteLeavesNoAckBehind(t *testing.T) {
	r := NewRuntime(func() int { return 1 }, nil)
	waiting := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { waiting <- r.Delete(ctx, "wg-peer", "a", time.Minute) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		n := len(r.acks)
		r.mu.Unlock()
		if n == 1 {
			break
		}
	}
	r.mu.Lock()
	if len(r.acks) != 1 {
		r.mu.Unlock()
		t.Fatal("control: a waiting delete registered no ack")
	}
	r.mu.Unlock()
	cancel()
	<-waiting
	if err := r.Delete(context.Background(), "wg-peer", "b", 20*time.Millisecond); !errors.Is(err, ErrNoAck) {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.acks) != 0 {
		t.Errorf("%d ack channels leaked", len(r.acks))
	}
}

// (b): tombstones and expired entries are dropped, a tombstone once acked or after a day, an
// expired entry a day after it ended. Controls: a live entry, a fresh tombstone and a recent expiry
// stay, and the peer still gets the tombstone on a resend.
func TestRuntimePrunesHeld(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	clock := now
	r := NewRuntime(func() int { return 1 }, func() time.Time { return clock })
	r.Put("dhcp4-lease", "192.0.2.1", nil, clock.Add(time.Hour))   // live
	r.Put("dhcp6-lease", "2001:db8::1", nil, clock.Add(time.Hour)) // live
	r.Put("dhcp4-lease", "192.0.2.2", nil, clock.Add(time.Minute)) // expires soon
	r.Put("dhcp4-lease", "192.0.2.3", nil, clock.Add(time.Hour))
	r.Remove("dhcp4-lease", "192.0.2.3") // tombstone, never acked
	r.Put("dhcp6-lease", "2001:db8::2", nil, clock.Add(time.Hour))
	r.Remove("dhcp6-lease", "2001:db8::2") // tombstone
	var ts Entry
	r.mu.Lock()
	ts = r.held["dhcp6-lease/2001:db8::2"]
	r.mu.Unlock()
	size := func() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.held) }

	r.Take()
	if size() != 5 {
		t.Fatalf("control: %d held, want 5", size())
	}
	// An ack for a tombstone drops it.
	r.Acked([]string{ackKey(ts)})
	r.Take()
	if size() != 4 {
		t.Errorf("an acked tombstone stayed: %d held", size())
	}
	// Five minutes past the hour: the entries that just ended and the local tombstone are recent, and
	// the one that ended an hour ago is not (an entry past its end is kept minutes).
	clock = now.Add(time.Hour + 5*time.Minute)
	r.Take()
	if size() != 3 {
		t.Errorf("recent expiry or fresh tombstone was dropped early, or the old one stayed: %d held, want 3", size())
	}
	r.Resend()
	if len(r.pending) != 3 {
		t.Errorf("a resend queued %d, want 3", len(r.pending))
	}
	// Two days on: the tombstone and the expired entries go; the long-expired live ones too.
	clock = now.Add(48 * time.Hour)
	r.Take()
	if size() != 0 {
		t.Errorf("%d entries held two days on, want 0", size())
	}
}

func aliasKeyN(i int) string {
	if i%2 == 0 {
		return fmt.Sprintf("ld_flood_v4|10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
	}
	return fmt.Sprintf("ld_flood_v6|2001:db8:%x::%x", i>>16&0xffff, i&0xffff)
}

// A standby keeps a tombstone the peer sent for minutes, not a day: 200,000 keys, half
// IPv4 and half IPv6, received and then removed, are gone after the retention, and still held a
// little before it (the control: the tombstone does its job, an older write on the same stream
// can't bring the key back). Live entries are kept throughout.
func TestReceivedTombstonesAreNotKeptForADay(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	clock := now
	r := NewRuntime(func() int { return 1 }, func() time.Time { return clock })
	const n = 200000
	var live, gone []Entry
	for i := 0; i < n; i++ {
		live = append(live, Entry{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(i + 1), Expires: now.Add(48 * time.Hour)})
		gone = append(gone, Entry{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(n + i + 1), Deleted: true})
	}
	keep := []Entry{{Class: "alias-entry", Key: "ld_keep_v4|192.0.2.1", Epoch: 1, Revision: 1, Expires: now.Add(48 * time.Hour)},
		{Class: "alias-entry", Key: "ld_keep_v6|2001:db8::1", Epoch: 1, Revision: 1, Expires: now.Add(48 * time.Hour)}}
	ctx := context.Background()
	r.Receive(ctx, live)
	r.Receive(ctx, gone)
	r.Receive(ctx, keep)
	size := func() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.held) }
	clock = now.Add(5 * time.Minute)
	r.Take()
	if size() != n+2 {
		t.Fatalf("control: the tombstones were dropped at 5 minutes: %d held, want %d", size(), n+2)
	}
	// An older write arriving late must not bring a key back.
	if _, err := r.Receive(ctx, live[:1]); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	back := r.held["alias-entry/"+aliasKeyN(0)]
	r.mu.Unlock()
	if !back.Deleted {
		t.Error("control: a late older write brought a removed key back")
	}
	clock = now.Add(11 * time.Minute)
	r.Take()
	if size() != 2 {
		t.Errorf("%d held 11 minutes after the removals, want the 2 live entries", size())
	}
	if len(r.Held("alias-entry")) != 2 {
		t.Errorf("live entries held: %d, want 2", len(r.Held("alias-entry")))
	}
}

// recordSink records what reaches it, failing deletes when told to.
type recordSink struct {
	puts, dels []string
	failDel    bool
	batches    int
}

func (s *recordSink) Put(_ context.Context, e Entry) error {
	s.puts = append(s.puts, e.Key)
	return nil
}
func (s *recordSink) Delete(_ context.Context, e Entry) error {
	s.dels = append(s.dels, e.Key)
	if s.failDel {
		return errors.New("refused")
	}
	return nil
}

type batchSink struct{ recordSink }

func (s *batchSink) PutAll(_ context.Context, es []Entry) error {
	s.batches++
	for _, e := range es {
		s.puts = append(s.puts, e.Key)
	}
	return nil
}
func (s *batchSink) DeleteAll(_ context.Context, es []Entry) error {
	s.batches++
	for _, e := range es {
		s.dels = append(s.dels, e.Key)
	}
	return s.recordSink.deleteErr()
}
func (s *recordSink) deleteErr() error {
	if s.failDel {
		return errors.New("refused")
	}
	return nil
}

// A delete is acknowledged once its sink has applied it, and not when the sink refused it (S-8).
func TestDeleteIsAckedAfterTheSink(t *testing.T) {
	for _, fail := range []bool{false, true} {
		r := NewRuntime(func() int { return 1 }, nil)
		sink := &recordSink{failDel: fail}
		r.Handle("alias-entry", sink)
		acks, err := r.Receive(context.Background(), []Entry{{Class: "alias-entry", Key: "ld_x_v6|2001:db8::1", Epoch: 1, Revision: 5, Deleted: true}})
		if fail && (len(acks) != 0 || err == nil) {
			t.Errorf("a refused delete was acked: %v, %v", acks, err)
		}
		if !fail && (len(acks) != 1 || err != nil) {
			t.Errorf("control: an applied delete wasn't acked: %v, %v", acks, err)
		}
	}
}

// A batch sink gets a run of the same kind in one call, in the order they came, and a put then a
// delete of one key stay in order (a delete batched ahead of its put would leave the key in).
func TestReceiveBatchesRunsInOrder(t *testing.T) {
	r := NewRuntime(func() int { return 1 }, nil)
	sink := &batchSink{}
	r.Handle("alias-entry", sink)
	var es []Entry
	for i := 0; i < 50; i++ {
		es = append(es, Entry{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(i + 1)})
	}
	es = append(es, Entry{Class: "alias-entry", Key: aliasKeyN(0), Epoch: 1, Revision: 99, Deleted: true},
		Entry{Class: "alias-entry", Key: aliasKeyN(1), Epoch: 1, Revision: 99, Deleted: true})
	acks, err := r.Receive(context.Background(), es)
	if err != nil {
		t.Fatal(err)
	}
	if sink.batches != 2 || len(sink.puts) != 50 || len(sink.dels) != 2 || len(acks) != 2 {
		t.Errorf("batches %d, puts %d, dels %d, acks %d; want 2, 50, 2, 2", sink.batches, len(sink.puts), len(sink.dels), len(acks))
	}
}

// A-3444: after promote-config on one box its epoch is above the other's, which has not adopted it.
// The other box's later write of a lease still wins on the promoted box. The control is a write that is
// older: it loses whatever its epoch.
func TestRuntimeLaterWriteWinsAcrossEpochs(t *testing.T) {
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	now := t0
	promoted := NewRuntime(func() int { return 1 }, func() time.Time { return now })
	other := NewRuntime(func() int { return 0 }, func() time.Time { return now })
	sp := &sink{got: map[string]string{}}
	promoted.Handle("dhcp4-lease", sp)
	ctx := context.Background()
	end := t0.Add(24 * time.Hour)
	promoted.Put("dhcp4-lease", "192.0.2.10", []byte("old-end"), end)
	now = now.Add(time.Minute)
	other.Put("dhcp4-lease", "192.0.2.10", []byte("renewed"), end.Add(time.Hour))
	other.Put("dhcp6-lease", "2001:db8::10", []byte("renewed6"), end.Add(time.Hour))
	if _, err := promoted.Receive(ctx, other.Take()); err != nil {
		t.Fatal(err)
	}
	if v, _ := sp.has("192.0.2.10"); v != "renewed" {
		t.Errorf("the other box's later renewal lost on the promoted box: %q", v)
	}
	// Control: an older write from the higher epoch still loses to the later one.
	late := Entry{Class: "dhcp4-lease", Key: "192.0.2.10", Value: []byte("stale"), Epoch: 5, Revision: 1}
	promoted.Receive(ctx, []Entry{late})
	if v, _ := sp.has("192.0.2.10"); v != "renewed" {
		t.Errorf("an older write won on its epoch: %q", v)
	}
}
