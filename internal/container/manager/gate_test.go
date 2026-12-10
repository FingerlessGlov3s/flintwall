package manager

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Five pulls with a limit of two: never more than two at once, all five finish, and the others
// show as queued while they wait. The control is the same five with a limit of five, which does
// reach five at once, so the test could see a gate that doesn't hold.
func TestGateLimitsConcurrency(t *testing.T) {
	for _, tc := range []struct{ max, wantPeak int }{{MaxPulls, 2}, {5, 5}} {
		g := &Gate{Max: tc.max}
		var cur, peak, done atomic.Int32
		release := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				g.Do(context.Background(), 0, func() (any, error) {
					n := cur.Add(1)
					for {
						p := peak.Load()
						if n <= p || peak.CompareAndSwap(p, n) {
							break
						}
					}
					<-release
					cur.Add(-1)
					done.Add(1)
					return nil, nil
				})
			}()
		}
		waitFor(t, "slots to fill", func() bool { r, q := g.Counts(); return r == tc.max && r+q == 5 })
		if r, q := g.Counts(); r != tc.max || q != 5-tc.max {
			t.Fatalf("max %d: running %d queued %d", tc.max, r, q)
		}
		close(release)
		wg.Wait()
		if int(peak.Load()) != tc.wantPeak || done.Load() != 5 {
			t.Fatalf("max %d: peak %d done %d", tc.max, peak.Load(), done.Load())
		}
		if r, q := g.Counts(); r != 0 || q != 0 {
			t.Fatalf("left running %d queued %d", r, q)
		}
	}
}

// A failing pull frees its slot, and a queued pull whose wait ends is refused and never run.
func TestGateFailureFreesAndWaitEnds(t *testing.T) {
	g := &Gate{Max: 1}
	hold := make(chan struct{})
	go g.Do(context.Background(), 0, func() (any, error) { <-hold; return nil, nil })
	waitFor(t, "slot", func() bool { r, _ := g.Counts(); return r == 1 })
	ran := false
	_, err := g.Do(context.Background(), 20*time.Millisecond, func() (any, error) { ran = true; return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "at most 1 image pulls") || ran {
		t.Fatalf("err %v ran %v", err, ran)
	}
	if _, q := g.Counts(); q != 0 {
		t.Fatalf("queued %d after the wait ended", q)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Do(ctx, 0, func() (any, error) { ran = true; return nil, nil }); err == nil || ran {
		t.Fatalf("a cancelled wait ran: %v", err)
	}
	close(hold)
	waitFor(t, "free", func() bool { r, q := g.Counts(); return r == 0 && q == 0 })
	if _, err := g.Do(context.Background(), 0, func() (any, error) { return nil, context.DeadlineExceeded }); err == nil {
		t.Fatal("error lost")
	}
	if r, _ := g.Counts(); r != 0 {
		t.Fatalf("a failed pull kept its slot: %d", r)
	}
}

// Queue order is arrival order.
func TestGateFIFO(t *testing.T) {
	g := &Gate{Max: 1}
	hold := make(chan struct{})
	go g.Do(context.Background(), 0, func() (any, error) { <-hold; return nil, nil })
	waitFor(t, "slot", func() bool { r, _ := g.Counts(); return r == 1 })
	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.Do(context.Background(), 0, func() (any, error) { mu.Lock(); order = append(order, i); mu.Unlock(); return nil, nil })
		}()
		waitFor(t, "queued", func() bool { _, q := g.Counts(); return q == i+1 })
	}
	close(hold)
	wg.Wait()
	if len(order) != 3 || order[0] != 0 || order[1] != 1 || order[2] != 2 {
		t.Fatalf("order %v", order)
	}
}
