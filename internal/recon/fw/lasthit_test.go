package fw

import (
	"testing"
	"time"
)

// The last-hit watch, read by what a status would show at each step. Expected values come from the reads alone: a
// counter that went up between two reads was hit between them; one that stayed was not; one that went down was reset.
func TestLastHitWatch(t *testing.T) {
	var w hitWatch
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	show := func(name string) map[string]any {
		out := map[string]any{}
		w.put(out, name, "")
		return out
	}
	// First read: r1 never hit, r2 already has packets, r3 too.
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r2": {5, 500}, "r3": {9, 900}}, t0)
	if s := show("r1"); s["last-hit"] != nil || s["last-hit-before"] != nil || s["last-hit-since"] != "2026-12-02T10:00:00Z" {
		t.Errorf("r1 at the first read: %v", s)
	}
	if s := show("r2"); s["last-hit"] != nil || s["last-hit-before"] != true {
		t.Errorf("r2 at the first read: %v", s)
	}
	// Five seconds on: r2 moved (hit within those 5 s), r1 and r3 did not.
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r2": {7, 700}, "r3": {9, 900}}, t0.Add(5*time.Second))
	if s := show("r2"); s["last-hit"] != "2026-12-02T10:00:05Z" || s["last-hit-within"] != int64(5) {
		t.Errorf("r2 moved: %v", s)
	}
	if s := show("r3"); s["last-hit"] != nil {
		t.Errorf("control: r3 did not move and says %v", s)
	}
	// An hour on, nothing moved: r2's last hit is kept, not moved to the new read.
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r2": {7, 700}, "r3": {9, 900}}, t0.Add(time.Hour))
	if s := show("r2"); s["last-hit"] != "2026-12-02T10:00:05Z" {
		t.Errorf("r2 unchanged: %v", s)
	}
	// r3 reset (reset-counters) and not hit since; r1 reset is no change (0 stays 0); r2 gone (its row removed).
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r3": {0, 0}}, t0.Add(2*time.Hour))
	if s := show("r3"); s["last-hit"] != nil || s["last-hit-before"] != nil || s["last-hit-since"] != "2026-12-02T11:00:00Z" {
		t.Errorf("r3 reset: %v", s)
	}
	if s := show("r2"); len(s) != 0 {
		t.Errorf("r2 gone: %v", s)
	}
	// Reset and hit between two reads: hit since the read before.
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r3": {9, 900}}, t0.Add(3*time.Hour))
	w.observe(map[string][2]uint64{"r1": {0, 0}, "r3": {2, 200}}, t0.Add(4*time.Hour))
	if s := show("r3"); s["last-hit"] != "2026-12-02T14:00:00Z" || s["last-hit-since"] != "2026-12-02T13:00:00Z" {
		t.Errorf("r3 reset and hit: %v", s)
	}
	if s := show("r1"); s["last-hit"] != nil {
		t.Errorf("control: r1 never moved and says %v", s)
	}
}
