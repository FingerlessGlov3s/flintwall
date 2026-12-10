package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Raw is a packet as the source hands it over: the network header onward, cut to the snap length.
type Raw struct {
	Ether   uint16
	Data    []byte
	VLAN    int
	WireLen int
	Dir     string
}

// Source is where packets come from: a ring on a packet socket, or a script in a test.
type Source interface {
	// Poll waits a short while for packets and delivers each. It returns when there are none yet, so the
	// caller can look at the clock; an error ends the run.
	Poll(deliver func(Raw)) error
	// Dropped is the packets the kernel dropped for want of room since the last call.
	Dropped() int64
	Close() error
}

// Run reads packets, and writes one JSON table to out for each interval, until the context ends or the
// duration is up. A parse that panics is counted and the run goes on: a hostile packet costs one packet.
func Run(ctx context.Context, sp Spec, src Source, out io.Writer) error {
	f, err := NewFilter(sp)
	if err != nil {
		return err
	}
	if sp.Interval < MinInterval || sp.Interval > MaxInterval {
		return fmt.Errorf("interval is %d to %d seconds", MinInterval, MaxInterval)
	}
	if sp.Duration < 1 || sp.Duration > MaxDuration {
		return fmt.Errorf("duration is 1 to %d seconds", MaxDuration)
	}
	agg := NewAggregator(f)
	enc := json.NewEncoder(out)
	interval := time.Duration(sp.Interval) * time.Second
	start := time.Now()
	last := start
	var dropped int64
	emitted := 0
	emit := func(now time.Time) error {
		secs := now.Sub(last).Seconds()
		last = now
		t := agg.Snapshot(now, secs, dropped)
		dropped = 0
		emitted++
		return enc.Encode(t)
	}
	deliver := func(r Raw) {
		defer func() {
			if recover() != nil {
				agg.Panicked()
			}
		}()
		agg.Add(Parse(r.Ether, r.Data, r.VLAN, r.WireLen, r.Dir), time.Now())
	}
	for {
		if err := ctx.Err(); err != nil {
			return emitLast(emit, last, err)
		}
		now := time.Now()
		if now.Sub(start) >= time.Duration(sp.Duration)*time.Second {
			// A table for a sliver of an interval (the interval ended a moment before the duration did)
			// would read as a rate over almost no time, and the caller's totals are the last table. It is
			// left out when a table has been sent; a run shorter than one interval sends this one.
			if emitted > 0 && now.Sub(last) <= 200*time.Millisecond {
				return nil
			}
			return emit(now)
		}
		if err := src.Poll(deliver); err != nil {
			return err
		}
		dropped += src.Dropped()
		if now = time.Now(); now.Sub(last) >= interval {
			if err := emit(now); err != nil {
				return err
			}
		}
	}
}

// emitLast writes the interval that was going when the run was stopped, so what it had seen shows, and
// ends cleanly for a stop.
func emitLast(emit func(time.Time) error, last time.Time, cause error) error {
	if time.Since(last) > 200*time.Millisecond {
		if err := emit(time.Now()); err != nil {
			return err
		}
	}
	if errors.Is(cause, context.Canceled) {
		return nil
	}
	return cause
}
