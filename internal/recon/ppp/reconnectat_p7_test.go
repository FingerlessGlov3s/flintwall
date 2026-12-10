package ppp

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testclock"
	"flintwall.org/flintwall/internal/tz"
)

// Reconnect-at follows the clock that does not step. The first sync after a boot with a
// wrong hardware clock steps the wall clock forward by days: the session is not ended at once.
// The controls are time really passing, which does end it, and a step back, which does not put
// the end off by the step.
func TestReconnectAtIgnoresAWallClockStep(t *testing.T) {
	// A start 10 minutes into a quiet part of the day, and a reconnect time two hours after it.
	start := time.Now()
	hhmm := start.In(tz.Local()).Add(2 * time.Hour).Format("15:04")
	c := &client{}
	if c.scheduledNow(hhmm, start, start) {
		t.Fatal("it is due the moment the session starts")
	}
	if c.scheduledNow(hhmm, start, start.Add(time.Hour)) {
		t.Error("it is due after one of the two hours")
	}
	// The wall clock is stepped three days forward, the monotonic clock one minute on.
	stepped := testclock.StepWall(start.Add(time.Minute), 72*time.Hour)
	if c.scheduledNow(hhmm, start, stepped) {
		t.Error("a forward step of the wall clock ended the session at once")
	}
	// Control: really three hours later (both clocks) it is due.
	c = &client{}
	c.scheduledNow(hhmm, start, start)
	if !c.scheduledNow(hhmm, start, start.Add(3*time.Hour)) {
		t.Error("two hours and more passed and it is not due")
	}
	// A step back by an hour: the wall clock has not reached the time, so it is not due, and it is due
	// when the wall clock gets there, an hour and a bit of real time later.
	d := &client{}
	d.scheduledNow(hhmm, start, start)
	back := testclock.StepWall(start.Add(2*time.Hour+time.Minute), -time.Hour)
	if d.scheduledNow(hhmm, start, back) {
		t.Error("the wall clock was stepped back and the time has not come, but it is due")
	}
	later := testclock.StepWall(start.Add(3*time.Hour+2*time.Minute), -time.Hour)
	if !d.scheduledNow(hhmm, start, later) {
		t.Error("the wall clock reached the time and it is not due")
	}
}
