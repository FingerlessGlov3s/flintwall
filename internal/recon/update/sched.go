package update

import "time"

// The check scheduler (update-flow-design.md, "Check scheduling"). It is pure: the subsystem
// gives it the clock and what it kept, and it says whether a check is due.
//
// Each box has a slot in every check-interval, picked at random once and kept, so boxes don't
// fetch on the hour together and one box always checks at the same point in its interval. The
// slot is judged by the wall clock; how long ago the last check ran is judged by the monotonic
// one, so a jump of the wall clock moves the next slot and can never make two checks close
// together.
const (
	// MinGap is the least time between two checks, whatever the clock says.
	MinGap = 5 * time.Minute
	// RetryBase is the wait after a first failed check; it doubles up to the check-interval.
	RetryBase = 15 * time.Minute
	// CatchupMin and CatchupMax bound the random wait before the check a start makes up when the
	// last good one is older than the interval.
	CatchupMin = time.Minute
	CatchupMax = 10 * time.Minute
)

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// SlotIndex numbers the slots of an interval: the slot t falls in. A slot begins at a Unix time
// that is the offset modulo the interval.
func SlotIndex(t time.Time, interval, offset time.Duration) int64 {
	return floorDiv(t.Unix()-int64(offset/time.Second), int64(interval/time.Second))
}

// NextSlot is the first slot boundary after t.
func NextSlot(t time.Time, interval, offset time.Duration) time.Time {
	iv := int64(interval / time.Second)
	return time.Unix((SlotIndex(t, interval, offset)+1)*iv+int64(offset/time.Second), 0).UTC()
}

// PickOffset picks a box's offset in [0, interval), whole seconds. rnd(n) returns a value in
// [0, n).
func PickOffset(rnd func(n int64) int64, interval time.Duration) time.Duration {
	n := int64(interval / time.Second)
	if n <= 0 {
		return 0
	}
	return time.Duration(rnd(n)) * time.Second
}

// RetryDelay is the wait after the failures-th failed check in a row: 15 minutes, doubling, never
// more than the interval.
func RetryDelay(failures int, interval time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := RetryBase
	for i := 1; i < failures && d < interval; i++ {
		d *= 2
	}
	if d > interval {
		d = interval
	}
	return d
}

// CatchupDelay is the random wait of 1 to 10 minutes.
func CatchupDelay(rnd func(n int64) int64) time.Duration {
	span := int64((CatchupMax - CatchupMin) / time.Second)
	return CatchupMin + time.Duration(rnd(span+1))*time.Second
}

// Input is what the scheduler judges.
type Input struct {
	Now  time.Time     // the wall clock
	Mono time.Duration // the monotonic clock, from any fixed start
	// LastAttempt is the wall time of the last check started, or zero if there has been none.
	LastAttempt time.Time
	// LastMono is Mono at that check, valid only if HaveMono.
	LastMono time.Duration
	HaveMono bool
	RetryAt  time.Time // zero if no retry is waiting
	// CatchupAt is when the start's catch-up check falls, zero if none.
	CatchupAt time.Time
	Interval  time.Duration
	Offset    time.Duration
}

// Decision is the scheduler's answer.
type Decision struct {
	Run bool
	Why string // catch-up, retry or slot when Run
	// ResetLast says the wall clock is earlier than the last check's, so the clock moved back: the
	// caller sets LastAttempt to Now, and the next slot is the next boundary from here.
	ResetLast bool
}

// Decide says whether a check is due.
func Decide(in Input) Decision {
	if in.HaveMono && in.Mono-in.LastMono < MinGap {
		return Decision{}
	}
	if !in.CatchupAt.IsZero() && !in.Now.Before(in.CatchupAt) {
		return Decision{Run: true, Why: "catch-up"}
	}
	if !in.RetryAt.IsZero() && !in.Now.Before(in.RetryAt) {
		return Decision{Run: true, Why: "retry"}
	}
	if in.LastAttempt.IsZero() {
		return Decision{}
	}
	if in.Now.Before(in.LastAttempt) {
		return Decision{ResetLast: true}
	}
	if SlotIndex(in.Now, in.Interval, in.Offset) > SlotIndex(in.LastAttempt, in.Interval, in.Offset) {
		return Decision{Run: true, Why: "slot"}
	}
	return Decision{}
}
