package fw

import (
	"sync"
	"time"
)

// statusKeep is how long one read of the kernel answers every row of a status listing: a listing
// of a thousand helper rows asks the kernel once, not a thousand times.
const statusKeep = time.Second

// memo holds one read of the kernel for statusKeep. It is cleared by an apply, so a status read after
// a commit is never older than the commit.
type memo[T any] struct {
	mu  sync.Mutex
	at  time.Time
	v   T
	err error
	ok  bool
}

func (m *memo[T]) get(now time.Time, f func() (T, error)) (T, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ok && now.Sub(m.at) < statusKeep && !now.Before(m.at) {
		return m.v, m.err
	}
	m.v, m.err = f()
	m.at, m.ok = now, true
	return m.v, m.err
}

func (m *memo[T]) clear() {
	m.mu.Lock()
	m.ok = false
	m.mu.Unlock()
}
