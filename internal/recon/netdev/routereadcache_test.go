package netdev

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// What asks for routes every second (a trigger's route or check condition,
// a listing of rows with their status) reads the kernel once while nothing changes, and again after
// any route message, link or address event, apply, restart of the subscription, or change of wanted
// routes. Without the route watcher nothing would say a read had gone stale, so none is kept.

func countingRead(n *int) func() ([]KernelRoute, error) {
	return func() ([]KernelRoute, error) {
		*n++
		return []KernelRoute{{Key: "k"}}, nil
	}
}

func TestRouteReadStandsUntilAnEvent(t *testing.T) {
	var e routeEvents
	var c routeReadCache
	e.watching.Store(true)
	d := &RoutesDesired{}
	n := 0
	for i := 0; i < 5; i++ {
		if list, err := c.fetch(&e, statusReadKey2{}, d, countingRead(&n)); err != nil || len(list) != 1 {
			t.Fatalf("%v %v", list, err)
		}
	}
	if n != 1 {
		t.Fatalf("five reads with nothing changing went to the kernel %d times, want 1", n)
	}
	for _, c2 := range []struct {
		why   string
		event func()
	}{
		{"a route message the filter would drop", func() { e.anySeq.Add(1) }},
		{"a link, address or apply", func() { e.seq.Add(1) }},
		{"another set of wanted routes", func() { d = &RoutesDesired{} }},
	} {
		before := n
		c.fetch(&e, statusReadKey2{}, d, countingRead(&n)) // a read after the last event, to stand
		mid := n
		c.fetch(&e, statusReadKey2{}, d, countingRead(&n))
		if n != mid {
			t.Fatalf("%s: the control read did not stand", c2.why)
		}
		c2.event()
		c.fetch(&e, statusReadKey2{}, d, countingRead(&n))
		if n != mid+1 {
			t.Errorf("%s: the read stood though something changed (reads %d before, %d after)", c2.why, before, n)
		}
	}
}

type statusReadKey2 struct{}

// With the watcher down no event can say a read is stale, so every call reads. The control is the
// same calls with the watcher up, above.
func TestRouteReadIsNotKeptWithoutTheWatcher(t *testing.T) {
	var e routeEvents
	var c routeReadCache
	n := 0
	for i := 0; i < 3; i++ {
		c.fetch(&e, statusReadKey2{}, nil, countingRead(&n))
	}
	if n != 3 {
		t.Errorf("with no watcher, 3 calls read the kernel %d times", n)
	}
	e.watching.Store(true)
	c.fetch(&e, statusReadKey2{}, nil, countingRead(&n))
	c.fetch(&e, statusReadKey2{}, nil, countingRead(&n))
	if n != 4 {
		t.Errorf("with the watcher up, two more calls read the kernel %d times", n-3)
	}
	// A read kept while the watcher was up stands no longer once it is down.
	e.watching.Store(false)
	c.fetch(&e, statusReadKey2{}, nil, countingRead(&n))
	if n != 5 {
		t.Errorf("a read kept while the watcher was up stood after it went down: %d reads", n)
	}
}

// An event during a read makes that read stale at once: the counts are taken before it.
func TestRouteReadTakenDuringAnEventIsStale(t *testing.T) {
	var e routeEvents
	var c routeReadCache
	e.watching.Store(true)
	n := 0
	c.fetch(&e, statusReadKey2{}, nil, func() ([]KernelRoute, error) {
		n++
		e.anySeq.Add(1) // a route changes while the dump runs
		return nil, nil
	})
	c.fetch(&e, statusReadKey2{}, nil, countingRead(&n))
	if n != 2 {
		t.Errorf("a read that an event overlapped stood: %d reads", n)
	}
}

func TestRouteReadAgeErrorAndKeys(t *testing.T) {
	var e routeEvents
	var c routeReadCache
	e.watching.Store(true)
	n := 0
	// An old read is read again, a guard against a lost event.
	c.fetch(&e, 1, nil, countingRead(&n))
	c.reads[1].at = time.Now().Add(-2 * statusMaxAge)
	c.fetch(&e, 1, nil, countingRead(&n))
	if n != 2 {
		t.Errorf("a read past %v stood: %d", statusMaxAge, n)
	}
	// An error is not kept, and drops the old read.
	boom := errors.New("boom")
	e.anySeq.Add(1)
	if _, err := c.fetch(&e, 1, nil, func() ([]KernelRoute, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	if c.reads[1] != nil {
		t.Error("a failed read was kept")
	}
	// Keys are apart, and the cache is bounded.
	c.maxKeys = 4
	for i := 0; i < 10; i++ {
		c.fetch(&e, 100+i, nil, countingRead(&n))
	}
	if len(c.reads) > 4 {
		t.Errorf("%d reads kept, the bound is 4", len(c.reads))
	}
	before := n
	c.fetch(&e, "a", nil, countingRead(&n))
	c.fetch(&e, "b", nil, countingRead(&n))
	if n != before+2 {
		t.Errorf("two keys shared one read")
	}
}

// Callers at once take one read between them: one dump, not one each.
func TestRouteReadsAtOnceShareOne(t *testing.T) {
	var e routeEvents
	var c routeReadCache
	e.watching.Store(true)
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.fetch(&e, 1, nil, func() ([]KernelRoute, error) {
				mu.Lock()
				n++
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				return nil, nil
			})
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Errorf("20 callers made %d dumps", n)
	}
}

// The route view asks the kernel for the destination's family only: IPv4 for an IPv4 prefix, IPv6 for an
// IPv6 one, both for no destination.
func TestViewFamilies(t *testing.T) {
	for _, c := range []struct {
		q    routeViewQuery
		want []int
	}{
		{routeViewQuery{dst: netip.MustParsePrefix("0.0.0.0/0")}, []int{4}},
		{routeViewQuery{dst: netip.MustParsePrefix("192.0.2.0/24"), table: 254}, []int{4}},
		{routeViewQuery{dst: netip.MustParsePrefix("::/0")}, []int{6}},
		{routeViewQuery{dst: netip.MustParsePrefix("2001:db8::/32")}, []int{6}},
		{routeViewQuery{}, []int{4, 6}},
	} {
		got := viewFamilies(c.q)
		if len(got) != len(c.want) || got[0] != c.want[0] {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
}
