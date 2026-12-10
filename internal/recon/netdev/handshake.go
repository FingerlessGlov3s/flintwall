package netdev

import (
	"sync"
	"time"
)

// handshakeClock gives a WireGuard peer's handshake age in whole seconds, for last-handshake-age,
// which a trigger compares with above= (15-triggers). A peer that has never had a handshake is at
// least as old as the time since this daemon first saw it in the kernel, so it counts from then:
// a tunnel that never comes up crosses above=3m like one that went quiet, rather than never
// matching.
type handshakeClock struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (h *handshakeClock) age(key string, now, handshake time.Time) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = map[string]time.Time{}
	}
	first, ok := h.seen[key]
	if !ok {
		first = now
		h.seen[key] = now
	}
	from := handshake
	if from.IsZero() {
		from = first
	}
	if d := now.Sub(from); d > 0 {
		return int64(d / time.Second)
	}
	return 0
}
