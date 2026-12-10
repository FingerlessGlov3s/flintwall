package disk

import (
	"sort"
	"sync"
	"time"
)

// FloodWindow is how long repeated faults of one class on one pool are folded into one line.
const FloodWindow = 5 * time.Second

// FloodLimiter folds a burst of the same fault into one line (A-2745). A pool that has lost its only disk makes the
// kernel post thousands of ereports a second, one class on one pool, for as long as the disk is gone. Each
// is not a news item: the first is logged and starts a pass of the disk code, the rest are counted, and
// the count is logged when the window ends. A different class or pool has its own window, and a quiet
// spell longer than the window starts the next burst afresh.
type FloodLimiter struct {
	Window time.Duration
	mu     sync.Mutex
	seen   map[floodKey]*floodState
}

type floodKey struct{ class, pool string }

type floodState struct {
	last       time.Time // when the line for this window was logged
	suppressed int
}

// Flood is one count to log: how many events of the class were folded since the last line.
type Flood struct {
	Class, Pool string
	Count       int
}

// Note says whether the event gets its own line (and its own pass), and, when it does, the count of
// events folded into the window before it.
func (l *FloodLimiter) Note(class, pool string, now time.Time) (first bool, before int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.Window
	if w <= 0 {
		w = FloodWindow
	}
	if l.seen == nil {
		l.seen = map[floodKey]*floodState{}
	}
	k := floodKey{class, pool}
	st, ok := l.seen[k]
	if !ok {
		l.seen[k] = &floodState{last: now}
		return true, 0
	}
	if now.Sub(st.last) >= w {
		before, st.suppressed, st.last = st.suppressed, 0, now
		return true, before
	}
	st.suppressed++
	return false, 0
}

// Flush returns the counts of windows that have ended with events still folded in them, so a burst that
// stops is still reported, and forgets a key that has been quiet for a window.
func (l *FloodLimiter) Flush(now time.Time) []Flood {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.Window
	if w <= 0 {
		w = FloodWindow
	}
	var out []Flood
	for k, st := range l.seen {
		if now.Sub(st.last) < w {
			continue
		}
		if st.suppressed > 0 {
			out = append(out, Flood{Class: k.class, Pool: k.pool, Count: st.suppressed})
		}
		delete(l.seen, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		return out[i].Pool < out[j].Pool
	})
	return out
}
