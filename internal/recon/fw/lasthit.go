package fw

import (
	"sync"
	"time"
)

// Last hit (A-4722, A-4807): when a row's counter last moved, so a rule that is used can be told from one that is
// not, on a stateless pair as on any other. Nothing is read for it: each time the core reads the table's counters
// for a status (the rules', NAT's and mangle's lists, the rules window, a pair's rows), the packet counts are
// compared with the read before, in memory. Its resolution is the time between two reads: a counter seen to move
// was hit at some time after the read before, which is said with it.

// hitState is one counter's watch.
type hitState struct {
	packets uint64
	// read is when the counter was last read; since is when the watch began (this core's first read of it, or the
	// read after it was reset); last is the read that saw it move, and within how long before that read the hit was.
	read, since, last time.Time
	within            time.Duration
	// before says the counter had packets when the watch began: hit at some time before since.
	before bool
}

// hitWatch is every counter's watch.
type hitWatch struct {
	mu sync.Mutex
	m  map[string]*hitState
}

// observe takes a whole read of the counters at now. A counter that went down was reset (reset-counters, or the
// table loaded anew as at a start); one not in the read is gone, and forgotten.
func (w *hitWatch) observe(counters map[string][2]uint64, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = make(map[string]*hitState, len(counters))
	}
	for name, v := range counters {
		p := v[0]
		h := w.m[name]
		switch {
		case h == nil:
			w.m[name] = &hitState{packets: p, read: now, since: now, before: p > 0}
			continue
		case p < h.packets:
			// Reset between the last read and this one: watched again from the last read, and hit since if it has
			// packets now.
			*h = hitState{packets: p, read: now, since: h.read}
			if p > 0 {
				h.last, h.within = now, now.Sub(h.since)
			}
			continue
		case p > h.packets:
			h.last, h.within = now, now.Sub(h.read)
		}
		h.packets, h.read = p, now
	}
	if len(w.m) > len(counters) {
		for name := range w.m {
			if _, ok := counters[name]; !ok {
				delete(w.m, name)
			}
		}
	}
}

// put writes a counter's last hit into a status: last-hit (when, to within last-hit-within seconds) once it has been
// seen to move, and last-hit-since, from when it has been watched. A counter with packets when the watch began says
// so with last-hit-before.
func (w *hitWatch) put(out map[string]any, name, prefix string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := w.m[name]
	if h == nil {
		return
	}
	out[prefix+"last-hit-since"] = h.since.UTC().Format(time.RFC3339)
	if !h.last.IsZero() {
		out[prefix+"last-hit"] = h.last.UTC().Format(time.RFC3339)
		out[prefix+"last-hit-within"] = int64((h.within + time.Second - 1) / time.Second)
	} else if h.before {
		out[prefix+"last-hit-before"] = true
	}
}
