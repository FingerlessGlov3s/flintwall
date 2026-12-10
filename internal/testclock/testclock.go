// Package testclock is for tests that need what chrony does to a box: a wall clock stepped while the
// monotonic clock goes on.
package testclock

import (
	"time"
	"unsafe"
)

// timeLayout is time.Time's own, as the standard library lays it out: wall, ext, loc.
type timeLayout struct {
	wall uint64
	ext  int64
	loc  *time.Location
}

const (
	hasMonotonic = 1 << 63
	secShift     = 30
)

// StepWall returns t with its wall clock moved by d (whole seconds) and its monotonic reading left as
// it was, which is what a step of the system clock does to time.Now(). A time with no monotonic reading
// is returned moved by d, as there is nothing else to leave.
func StepWall(t time.Time, d time.Duration) time.Time {
	l := (*timeLayout)(unsafe.Pointer(&t))
	if l.wall&hasMonotonic == 0 {
		return t.Add(d)
	}
	l.wall += uint64(d/time.Second) << secShift
	return t
}
