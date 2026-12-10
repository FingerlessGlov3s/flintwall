//go:build linux

package trigger

import (
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testclock"
)

// The lab's check of the retry-for wait with the real wall clock: a delivery waits with a retry-for of an hour, the clock is
// stepped two hours forward while the core runs and the queue is saved again, and a restart (the file read by a
// process whose wall clock is the stepped one) finds the delivery still waiting. Control: an hour that really passes
// ends it (a time carrying no separate monotonic reading, as the read-back test does it).
func TestLabQueueAcrossARealClockStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for _, d := range []Delivery{
		{ID: "d4", Trigger: "t", URL: "https://203.0.113.5/h", Attempts: 1, Created: start, Deadline: start.Add(time.Hour), Next: start},
		{ID: "d6", Trigger: "u", URL: "https://[2001:db8::5]/h", Attempts: 1, Created: start, Deadline: start.Add(time.Hour), Next: start},
	} {
		if err := q.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	testclock.StepSystemClock(t, 2*time.Hour)
	// The queue is saved after the step (a third delivery, another trigger).
	if err := q.Add(Delivery{ID: "d4b", Trigger: "v", URL: "https://203.0.113.6/h", Attempts: 1, Created: time.Now(), Deadline: time.Now().Add(time.Hour), Next: time.Now()}); err != nil {
		t.Fatal(err)
	}
	r, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	_, expired, _ := r.Due(time.Now().Add(30 * time.Minute).Round(0))
	if len(expired) != 0 {
		t.Errorf("a step of the real clock ended %d deliveries 30 minutes into their hour (of the one before the step, and after it)", len(expired))
	}
	r, _ = OpenQueue(path)
	_, expired, _ = r.Due(time.Now().Add(61 * time.Minute).Round(0))
	if len(expired) != 3 {
		t.Errorf("control: an hour that passed ended %d of 3", len(expired))
	}
}
