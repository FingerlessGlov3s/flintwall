package trigger

import (
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testclock"
)

// A delivery read back from the queue file keeps its time when the wall clock is stepped forward
// after the start; time really passing still ends it. The same delivery in the same file: the control for
// the first half is the second, which fails without the load step on neither side.
func TestQueuedDeliveryDeadlineIgnoresAWallClockStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := q.Add(Delivery{ID: "d1", Trigger: "t", URL: "https://203.0.113.5/h", Attempts: 1, Deadline: start.Add(time.Hour).Round(0), Next: start.Round(0)}); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(Delivery{ID: "d2", Trigger: "u", URL: "https://[2001:db8::5]/h", Attempts: 1, Deadline: start.Add(time.Hour).Round(0), Next: start.Round(0)}); err != nil {
		t.Fatal(err)
	}
	reopen := func() *Queue {
		r, err := OpenQueue(path)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// Stepped three days: the monotonic clock moved a moment, the wall clock three days.
	r := reopen()
	_, expired, _ := r.Due(testclock.StepWall(time.Now(), 72*time.Hour))
	if len(expired) != 0 {
		t.Errorf("a clock step expired %d deliveries", len(expired))
	}
	// Control: three days that really passed (a time carrying no separate monotonic reading) do.
	r = reopen()
	_, expired, _ = r.Due(time.Now().Add(72 * time.Hour).Round(0))
	if len(expired) != 2 {
		t.Errorf("control: three real days expired %d of 2 deliveries", len(expired))
	}
}

// A-4083: the queue saves a deadline as the wall clock reads for that instant when it is saved, so a
// step of the wall clock while the core ran is not written into the file. Reopened after a step of two hours
// forward (the file read by a core whose wall clock is the stepped one), a delivery with retry-for of an hour
// still has the hour. Control: with no step the file reads back the same remaining time, and an hour really
// passing ends it.
func TestQueueSavesDeadlinesAsTheClockReadsNow(t *testing.T) {
	for _, step := range []time.Duration{0, 2 * time.Hour} {
		path := filepath.Join(t.TempDir(), "queue.json")
		q, err := OpenQueue(path)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		// The core made the delivery before the step, and saved the queue after it.
		d := Delivery{ID: "d1", Trigger: "t", URL: "https://203.0.113.5/h", Attempts: 1, Created: start, Deadline: start.Add(time.Hour), Next: start}
		q.now = func() time.Time { return testclock.StepWall(start, step) }
		if err := q.Add(d); err != nil {
			t.Fatal(err)
		}
		// The restart: the new core's wall clock is the stepped one, and so is its reading of the file.
		r, err := OpenQueue(path)
		if err != nil {
			t.Fatal(err)
		}
		// Just short of the hour after the start, the delivery is still wanted whatever the step was.
		_, expired, _ := r.Due(time.Now().Add(59 * time.Minute).Round(0).Add(step))
		if len(expired) != 0 {
			t.Errorf("step %v: a step of the wall clock ended a delivery after 59 minutes of its hour", step)
		}
		r, _ = OpenQueue(path)
		_, expired, _ = r.Due(time.Now().Add(61 * time.Minute).Round(0).Add(step))
		if len(expired) != 1 {
			t.Errorf("step %v: control: the hour that really passed did not end it", step)
		}
	}
}
