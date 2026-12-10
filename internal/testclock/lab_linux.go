//go:build linux

package testclock

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// StepSystemClock sets the box's real wall clock forward (or back) by d, as chrony or a hand set does, for a lab
// test on a VM of its own: it needs root and FW_LAB_STEP_CLOCK=1, and skips otherwise. The returned function puts
// the clock back by the same amount from where it is then, and is also run when the test ends if it was not.
func StepSystemClock(t testing.TB, d time.Duration) (restore func()) {
	t.Helper()
	if os.Getenv("FW_LAB_STEP_CLOCK") != "1" || os.Geteuid() != 0 {
		t.Skip("steps the real clock: needs root and FW_LAB_STEP_CLOCK=1 on a VM of its own")
	}
	shift := func(by time.Duration) {
		var tv syscall.Timeval
		if err := syscall.Gettimeofday(&tv); err != nil {
			t.Fatal(err)
		}
		n := time.Unix(int64(tv.Sec), int64(tv.Usec)*1000).Add(by)
		tv = syscall.Timeval{Sec: n.Unix(), Usec: int64(n.Nanosecond() / 1000)}
		if err := syscall.Settimeofday(&tv); err != nil {
			t.Fatal(err)
		}
	}
	shift(d)
	done := false
	restore = func() {
		if !done {
			done = true
			shift(-d)
		}
	}
	t.Cleanup(restore)
	return restore
}
