//go:build linux

package l2tp

import (
	"context"
	"fmt"
	"time"
)

// within runs f and waits for it for at most limit, or until ctx ends. The library's calls can wait
// for ever on a server that ends a tunnel at the wrong moment, and a client held in one is never
// dialled again: the dial gives up instead, and what f is stuck in is left behind. f's
// result after that is dropped.
func within[T any](ctx context.Context, limit time.Duration, f func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f()
		ch <- result{v, err}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case <-t.C:
		var zero T
		return zero, fmt.Errorf("the library did not answer in %s", limit)
	}
}

// pollUntil polls ready every step until it is true, the time is up, or ctx ends. A client being
// stopped does not wait out the rest of the time. It reports whether ready came true.
func pollUntil(ctx context.Context, total, step time.Duration, ready func() bool) bool {
	deadline := time.NewTimer(total)
	defer deadline.Stop()
	tick := time.NewTicker(step)
	defer tick.Stop()
	for {
		if ready() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
}
