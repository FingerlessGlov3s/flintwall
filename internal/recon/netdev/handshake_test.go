package netdev

import (
	"testing"
	"time"
)

// A handshake's age is the time since it, and a peer with none counts from when it was first seen,
// so above=3m matches a tunnel that never came up as well as one that went quiet.
func TestHandshakeAge(t *testing.T) {
	var h handshakeClock
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := h.age("wg0/a", t0, time.Time{}); got != 0 {
		t.Errorf("first seen, never: %d", got)
	}
	if got := h.age("wg0/a", t0.Add(200*time.Second), time.Time{}); got != 200 {
		t.Errorf("never, 200 s after it was first seen: %d", got)
	}
	if got := h.age("wg0/a", t0.Add(200*time.Second), t0.Add(170*time.Second)); got != 30 {
		t.Errorf("a handshake 30 s ago: %d", got)
	}
	// Another peer has its own first sight.
	if got := h.age("wg0/b", t0.Add(200*time.Second), time.Time{}); got != 0 {
		t.Errorf("another peer: %d", got)
	}
	// A handshake reported a moment in the future, by a clock step, is no age, not a negative one.
	if got := h.age("wg0/a", t0, t0.Add(time.Second)); got != 0 {
		t.Errorf("a future handshake: %d", got)
	}
}
