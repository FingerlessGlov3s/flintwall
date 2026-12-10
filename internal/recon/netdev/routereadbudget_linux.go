//go:build linux

package netdev

import (
	"fmt"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// ROUTE-READ-CHURN-1 (A-2838): a read of a big table that is changing as fast as BIRD loads a full table
// is interrupted by the kernel again and again, and restarted up to dumpTries times, which took about two
// minutes at a million routes. The reads the route view makes have a budget: past it the read stops
// and the view says the table is changing, which is the truth, instead of waiting, and never shows a
// dump the kernel flagged as inconsistent as if it were the table.

// routeViewReadLimit is how long one read for the route view may take, the retries included. A quiet
// table of a million routes reads in about a second (measured), so this is many times that.
var routeViewReadLimit = 15 * time.Second

// readBudget bounds one read of the routes. A nil budget is no bound. It is shared between the goroutine
// that reads and the caller that stops waiting.
type readBudget struct {
	until       time.Time
	stopped     atomic.Bool // the caller has stopped waiting: no more tries, and the dump in hand is dropped
	interrupted atomic.Bool // the kernel flagged a dump as interrupted by a change at least once
}

func (b *readBudget) over() bool {
	return b != nil && (b.stopped.Load() || !b.until.IsZero() && time.Now().After(b.until))
}

func (b *readBudget) sawInterrupt() {
	if b != nil {
		b.interrupted.Store(true)
	}
}

// overError is the error of a read that ran out of its budget.
func (b *readBudget) overError(limit time.Duration) error {
	if b.interrupted.Load() {
		return fmt.Errorf("%w: the kernel's routing table was changing all through the %s this read was given, so a consistent list could not be made: try again, or narrow it with dst-address and table", recon.ErrViewChanging, limit)
	}
	return fmt.Errorf("%w: reading the kernel's routing table took more than the %s this read was given: try again, or narrow it with dst-address and table", recon.ErrViewChanging, limit)
}

// readLimited runs read with a budget of limit, and stops waiting for it when the budget is spent, which
// the read sees at its next message and ends. The read in hand finishes by itself (the kernel's dump is
// drained, never parsed), and while it does a second read is refused rather than begun, so a table the
// kernel can't dump in time doesn't pile reads up.
func (k *Kernel) readLimited(limit time.Duration, read func(b *readBudget) ([]KernelRoute, error)) ([]KernelRoute, error) {
	if !k.viewReading.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("%w: the last read of the kernel's routing table is still finishing: try again in a moment", recon.ErrViewChanging)
	}
	b := &readBudget{until: time.Now().Add(limit)}
	type result struct {
		list []KernelRoute
		err  error
	}
	done := make(chan result, 1)
	go func() {
		defer k.viewReading.Store(false)
		list, err := read(b)
		done <- result{list, err}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-done:
		return r.list, r.err
	case <-t.C:
		b.stopped.Store(true)
		return nil, b.overError(limit)
	}
}
