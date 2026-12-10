package manager

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// MaxPulls is how many image pulls run at once (A-824). Each pull's dataset has a refquota, but
// pulls of large images together, or auto updates of many containers landing at once, could use
// many times that on the system pool. The rest wait their turn, and status says so.
const MaxPulls = 2

// Gate runs at most Max functions at once and queues the rest in arrival order.
type Gate struct {
	Max int

	mu      sync.Mutex
	running int
	waiting []chan struct{}
}

// Do waits for a free slot, for at most wait (0 means as long as ctx allows), then runs fn. A wait
// that ends first returns an error naming the limit, and fn is not run.
func (g *Gate) Do(ctx context.Context, wait time.Duration, fn func() (any, error)) (any, error) {
	if err := g.acquire(ctx, wait); err != nil {
		return nil, err
	}
	defer g.release()
	return fn()
}

func (g *Gate) acquire(ctx context.Context, wait time.Duration) error {
	g.mu.Lock()
	if g.running < g.Max && len(g.waiting) == 0 {
		g.running++
		g.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	g.waiting = append(g.waiting, ch)
	g.mu.Unlock()
	var timeout <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-ch:
		return nil
	case <-timeout:
		if g.dequeue(ch) {
			return fmt.Errorf("still queued after %s: at most %d image pulls run at once", wait, g.Max)
		}
		return nil // it was handed the slot as the timer fired
	case <-ctx.Done():
		if g.dequeue(ch) {
			return ctx.Err()
		}
		g.release()
		return ctx.Err()
	}
}

// dequeue removes ch from the queue, and says whether it was still there.
func (g *Gate) dequeue(ch chan struct{}) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, c := range g.waiting {
		if c == ch {
			g.waiting = append(g.waiting[:i], g.waiting[i+1:]...)
			return true
		}
	}
	return false
}

func (g *Gate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.waiting) > 0 {
		ch := g.waiting[0]
		g.waiting = g.waiting[1:]
		close(ch) // the slot passes on, so running stays
		return
	}
	g.running--
}

// Counts are the pulls running and the pulls queued now.
func (g *Gate) Counts() (running, queued int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.running, len(g.waiting)
}
