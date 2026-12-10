package trigger

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// A receiver that is down holds back that receiver's later deliveries and no other
// receiver's. Control: two deliveries to the one receiver still go in order.
func TestQueueOrdersPerReceiver(t *testing.T) {
	q, err := OpenQueue(filepath.Join(t.TempDir(), "q.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Delivery{
		{ID: "a1", Trigger: "t", URL: "https://a.example/h", Created: t0, Deadline: t0.Add(time.Hour), Next: t0},
		{ID: "b1", Trigger: "t", URL: "https://[2001:db8::2]/h", Created: t0, Deadline: t0.Add(time.Hour), Next: t0},
		{ID: "a2", Trigger: "t", URL: "https://a.example/h", Created: t0, Deadline: t0.Add(time.Hour), Next: t0},
	} {
		q.Add(d)
	}
	due, _, _ := q.Due(t0)
	if len(due) != 2 || due[0].ID != "a1" || due[1].ID != "b1" {
		t.Fatalf("one at a time per receiver: %+v", due)
	}
	q.Done("a1", false, "refused", t0)
	q.Done("b1", true, "", t0)
	for _, at := range []time.Duration{0, 5 * time.Second} {
		if due, _, _ := q.Due(t0.Add(at)); len(due) != 0 {
			t.Fatalf("a1 backing off must hold a2, and b has nothing left: %+v", due)
		}
	}
	if due, _, _ := q.Due(t0.Add(10 * time.Second)); len(due) != 1 || due[0].ID != "a1" {
		t.Fatalf("the retry first: %+v", due)
	}
}

// A trigger's waiting deliveries are bounded; the oldest go, counted, and another
// trigger's are untouched.
func TestQueueIsBoundedPerTrigger(t *testing.T) {
	q, err := OpenQueue(filepath.Join(t.TempDir(), "q.json"))
	if err != nil {
		t.Fatal(err)
	}
	q.Add(Delivery{ID: "other", Trigger: "o", Created: t0, Deadline: t0.Add(time.Hour), Next: t0})
	for i := 0; i < MaxPending+7; i++ {
		if err := q.Add(Delivery{ID: "d" + strconv.Itoa(i), Trigger: "t", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if q.Pending("t") != MaxPending || q.Pending("o") != 1 || q.Dropped() != 7 {
		t.Fatalf("pending %d/%d, dropped %d", q.Pending("t"), q.Pending("o"), q.Dropped())
	}
	due, _, _ := q.Due(t0)
	for _, d := range due {
		if d.Trigger == "t" && d.ID != "d7" {
			t.Fatalf("the oldest should have gone, first kept is %s", d.ID)
		}
	}
}
