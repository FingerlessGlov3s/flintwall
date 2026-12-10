package netdev

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKill is a flush run that waits to be let go, so a test can see a run in progress.
type fakeKill struct {
	mu      sync.Mutex
	calls   [][]netip.Addr
	started chan int
	release [16]chan error // by run, from 1
}

func newFakeKill() *fakeKill {
	f := &fakeKill{started: make(chan int, 16)}
	for i := range f.release {
		f.release[i] = make(chan error, 1)
	}
	return f
}

func (f *fakeKill) kill(ctx context.Context, targets []netip.Addr, progress func(flushProgress)) (int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(targets))
	n := len(f.calls)
	// Announced while the lock is held, so two runs starting together are announced in the order they were numbered.
	f.started <- n
	f.mu.Unlock()
	progress(flushProgress{Read: 256, Total: 1000, Ended: 7})
	select {
	case err := <-f.release[n]:
		return len(targets), err
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-time.After(10 * time.Second):
		return 0, nil // let go by no one: a run that never ended would hang the test, not fail it
	}
}

func waitStart(t *testing.T, f *fakeKill, want int) {
	t.Helper()
	select {
	case n := <-f.started:
		if n != want {
			t.Fatalf("run %d started, want %d", n, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("run %d never started", want)
	}
}

func waitState(t *testing.T, q *flushQueue, key, want string) (string, *flushRecord) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, prog, last := q.status(key)
		if st == want {
			return prog, last
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: state %q, want %q", key, st, want)
		}
		time.Sleep(time.Millisecond)
	}
}

var (
	key4 = "0.0.0.0/0 table 254 metric 20"
	key6 = "::/0 table 254 metric 1024"
	wan4 = netip.MustParseAddr("198.51.100.17")
	wan6 = netip.MustParseAddr("2001:db8:a1::1")
)

// A-1215: one run per route at a time, after the withdrawal returns. A withdrawal during a run gets a
// run of its own after it, and more before that starts join it, so none is lost and none runs twice.
// Each family's route is its own, and runs alongside the other's.
func TestFlushRunsOneAtATimePerRoute(t *testing.T) {
	f := newFakeKill()
	var doneMu sync.Mutex
	var done []string
	q := &flushQueue{kill: f.kill}
	q.onDone(func(k string) { doneMu.Lock(); done = append(done, k); doneMu.Unlock() })

	if st, _, _ := q.status(key4); st != "none" {
		t.Fatalf("before any withdrawal: %q", st)
	}
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitStart(t, f, 1)
	q.ask(key6, flushJob{Addrs: []netip.Addr{wan6}}) // the other family: its own run, at once
	waitStart(t, f, 2)
	prog, _ := waitState(t, q, key4, "running")
	if prog != "256 of 1000 flows looked at, 7 ended" {
		t.Errorf("progress %q", prog)
	}
	// Withdrawn again, three times, while the IPv4 run goes: one more run, for all they asked.
	other := netip.MustParseAddr("198.51.100.18")
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	q.ask(key4, flushJob{Addrs: []netip.Addr{other}})
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitState(t, q, key4, "running, another queued")
	select {
	case n := <-f.started:
		t.Fatalf("run %d started while the route's first still ran", n)
	case <-time.After(50 * time.Millisecond):
	}
	f.release[1] <- nil // IPv4's first run ends; its queued one starts
	waitStart(t, f, 3)
	waitState(t, q, key4, "running")
	f.release[3] <- nil
	f.release[2] <- nil
	_, last4 := waitState(t, q, key4, "done")
	_, last6 := waitState(t, q, key6, "done")
	q.wg.Wait()
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("%d runs, want 3: two for IPv4, one for IPv6 (%v)", len(calls), calls)
	}
	if !slices.Equal(calls[2], []netip.Addr{wan4, other}) {
		t.Errorf("the queued run was for %v, want every address the withdrawals during the first asked for", calls[2])
	}
	if last4 == nil || last4.Count != 2 || last4.Err != "" || last6 == nil || last6.Count != 1 {
		t.Errorf("last runs: %+v %+v", last4, last6)
	}
	doneMu.Lock()
	if len(done) != 3 {
		t.Errorf("told of %d ends, want 3: %v", len(done), done)
	}
	doneMu.Unlock()
	if len(q.failed()) != 0 {
		t.Errorf("alarms with nothing failed: %v", q.failed())
	}
}

// A run that fails, or runs out of time, says so in the route's status and its alarm, until a later
// run for the route succeeds. One whose addresses couldn't be read fails without a run. The control
// for each is the route beside it, which succeeds.
func TestFlushFailureIsSaid(t *testing.T) {
	f := newFakeKill()
	q := &flushQueue{kill: f.kill}
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitStart(t, f, 1)
	f.release[1] <- errors.New("conntrack: operation not permitted")
	_, last := waitState(t, q, key4, "failed")
	if !strings.Contains(last.String(), "operation not permitted") {
		t.Errorf("last-flush %q doesn't say why", last.String())
	}
	if _, ok := q.failed()[key4]; !ok {
		t.Error("a failed run has no alarm")
	}
	// Addresses that couldn't be read: failed, with nothing run.
	q.ask(key6, flushJob{Err: errors.New("addresses of wan1: no such device")})
	_, last = waitState(t, q, key6, "failed")
	if !strings.Contains(last.Err, "no such device") || len(q.failed()) != 2 {
		t.Errorf("a job that couldn't read its addresses: %+v, alarms %v", last, q.failed())
	}
	// A later run that succeeds clears the IPv4 alarm; IPv6's stays.
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitStart(t, f, 2)
	f.release[2] <- nil
	waitState(t, q, key4, "done")
	if fl := q.failed(); len(fl) != 1 || fl[key6].Err == "" {
		t.Errorf("after IPv4's run succeeded, alarms %v, want IPv6's only", fl)
	}
	// Out of time.
	was := flushRunDeadline
	flushRunDeadline = 30 * time.Millisecond
	defer func() { flushRunDeadline = was }()
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitStart(t, f, 3)
	_, last = waitState(t, q, key4, "failed")
	if !strings.Contains(last.Err, "deadline") {
		t.Errorf("a run out of time says %q", last.Err)
	}
	q.wg.Wait()
}

// A withdrawal with no address to flush for records that, and fails nothing.
func TestFlushWithNothingToFlush(t *testing.T) {
	f := newFakeKill()
	q := &flushQueue{kill: f.kill}
	q.ask(key4, flushJob{})
	_, last := waitState(t, q, key4, "done")
	if !strings.Contains(last.String(), "no address to flush for") || len(f.calls) != 0 {
		t.Errorf("last-flush %q, %d runs of conntrack", last.String(), len(f.calls))
	}
}

// The alarm names the route and says what happened, with no internal ids in it.
func TestFlushAlarmText(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Alerts reads the kernel's routes first, which needs Linux")
	}
	k := &Kernel{}
	k.init()
	k.checks, k.now = newCheckManager(nil), time.Now
	f := newFakeKill()
	k.flushQ.kill = f.kill
	k.flushQ.ask(key6, flushJob{Addrs: []netip.Addr{wan6}})
	waitStart(t, f, 1)
	f.release[1] <- errors.New("stopped after 512 of 9000 flows read: context deadline exceeded")
	waitState(t, &k.flushQ, key6, "failed")
	s := &Routes{k: k}
	got := s.Alerts(context.Background(), &RoutesDesired{Routes: []RouteSpec{{Key: key6}}})
	if len(got) != 1 || got[0].Kind != "flush-failed:"+key6 || !strings.Contains(got[0].Detail, "512 of 9000") || !strings.Contains(got[0].Detail, key6) {
		t.Fatalf("alerts %+v", got)
	}
	// With the route no longer wanted there is no later run to clear it, so the alarm ends.
	if got := s.Alerts(context.Background(), &RoutesDesired{}); len(got) != 0 {
		t.Errorf("an alarm for a route no longer wanted: %+v", got)
	}
}

// The alarm of a failed run ends with the route when no later run comes, and a failure is aged
// out. Controls: a route still wanted keeps its alarm, and so does a recent failure.
func TestFlushFailureEndsWithItsRoute(t *testing.T) {
	f := newFakeKill()
	clock := time.Now()
	q := &flushQueue{kill: f.kill, now: func() time.Time { return clock }}
	q.ask(key4, flushJob{Addrs: []netip.Addr{wan4}})
	waitStart(t, f, 1)
	f.release[1] <- errors.New("conntrack: operation not permitted")
	waitState(t, q, key4, "failed")
	q.ask(key6, flushJob{Err: errors.New("addresses of wan1: no such device")})
	waitState(t, q, key6, "failed")
	q.retain(map[string]bool{key4: true, key6: true}, time.Hour)
	if len(q.failed()) != 2 {
		t.Fatalf("a wanted route or a recent failure lost its alarm: %v", q.failed())
	}
	q.retain(map[string]bool{key4: true}, time.Hour)
	if _, ok := q.failed()[key6]; ok || len(q.failed()) != 1 {
		t.Errorf("a route no longer wanted keeps its alarm: %v", q.failed())
	}
	clock = clock.Add(2 * time.Hour)
	q.retain(map[string]bool{key4: true}, time.Hour)
	if len(q.failed()) != 0 {
		t.Errorf("an old failure is never aged out: %v", q.failed())
	}
}
