package trigger

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Measurement: the cost of queueing deliveries while a receiver is down, as Add rewrites the
// whole file. Run with FLINTWALL_MEASURE=1; FLINTWALL_MEASURE_N is how many are queued.
func TestMeasureQueueAdd(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("a measurement: set FLINTWALL_MEASURE=1")
	}
	n := 2000
	if v, err := strconv.Atoi(os.Getenv("FLINTWALL_MEASURE_N")); err == nil && v > 0 {
		n = v
	}
	q, err := OpenQueue(filepath.Join(t.TempDir(), "q.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var last time.Duration
	start := time.Now()
	for i := 0; i < n; i++ {
		d := Delivery{ID: NewID(), Trigger: "wan-down", Action: "a1", URL: "https://192.0.2.10/hook", Method: "POST",
			Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"identity":"fw","trigger":"wan-down","state":"active","time":"2026-01-01T00:00:00Z","conditions":"link wan0 down"}`,
			Created: now, Deadline: now.Add(24 * time.Hour), Next: now}
		t0 := time.Now()
		if err := q.Add(d); err != nil {
			t.Fatal(err)
		}
		last = time.Since(t0)
	}
	total := time.Since(start)
	fi, _ := os.Stat(filepath.Join(filepath.Dir(q.path), "q.json"))
	t.Logf("%d adds: %v total, last add %v, file %d bytes", n, total, last, fi.Size())
	_ = fmt.Sprint
}

// A-3836: 500 queued deliveries of 8 KiB (the bound of one trigger), each Add and each Done
// rewriting and syncing the whole file. Run on a lab VM with FLINTWALL_MEASURE=1; the numbers go in the
// results note. The stated line for changing the file format is an Add or a Done over 100 ms.
func TestMeasureQueue500Of8KiB(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("a measurement: set FLINTWALL_MEASURE=1")
	}
	dir := os.Getenv("FLINTWALL_MEASURE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	path := filepath.Join(dir, "q.json")
	t.Cleanup(func() { os.Remove(path) })
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	body := make([]byte, 8<<10)
	for i := range body {
		body[i] = 'a' + byte(i%26)
	}
	var addMax, addLast time.Duration
	var ids []string
	for i := 0; i < MaxPending; i++ {
		d := Delivery{ID: NewID(), Trigger: "wan-down", Action: "a1", URL: "https://192.0.2.10/hook", Method: "POST",
			Body: string(body), Created: now, Deadline: now.Add(24 * time.Hour), Next: now}
		ids = append(ids, d.ID)
		t0 := time.Now()
		if err := q.Add(d); err != nil {
			t.Fatal(err)
		}
		addLast = time.Since(t0)
		addMax = max(addMax, addLast)
	}
	if got := q.Pending("wan-down"); got != MaxPending {
		t.Fatalf("pending %d, want %d", got, MaxPending)
	}
	fi, _ := os.Stat(path)
	// One more: the oldest goes (the bound), and the cost is the same write.
	t0 := time.Now()
	q.Add(Delivery{ID: NewID(), Trigger: "wan-down", Action: "a1", URL: "https://192.0.2.10/hook", Method: "POST", Body: string(body), Created: now, Deadline: now.Add(24 * time.Hour), Next: now})
	over := time.Since(t0)
	if q.Pending("wan-down") != MaxPending || q.Dropped() != 1 {
		t.Errorf("past the bound: pending %d, dropped %d", q.Pending("wan-down"), q.Dropped())
	}
	var doneMax time.Duration
	for _, id := range ids[1:50] {
		t0 := time.Now()
		q.Done(id, true, "", now)
		doneMax = max(doneMax, time.Since(t0))
	}
	t.Logf("500 deliveries of 8 KiB: file %d bytes; Add at 500 %v (slowest %v), Add past the bound %v; slowest of 49 Done %v", fi.Size(), addLast, addMax, over, doneMax)
}
