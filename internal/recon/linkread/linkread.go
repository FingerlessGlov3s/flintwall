// Package linkread is the one rule for reading the kernel's tables when the read may fail:
// a failed read is not an empty answer. An interrupted dump is read again; a read that still
// fails keeps the last answer that worked (and says so), so a reader never reports "nothing
// there" for "could not look" and a subsystem that plans from it does not stop what runs.
package linkread

import (
	"log/slog"
	"sync"
)

// Tries bounds how often an interrupted dump is repeated.
const Tries = 5

// Retry runs f up to Tries times while it reports an interrupted dump. The last error is
// returned as it is, so a persistent interruption is reported, never hidden.
func Retry[T any](f func() (T, error)) (T, error) {
	var out T
	var err error
	for try := 0; try < Tries; try++ {
		out, err = f()
		if !interrupted(err) {
			break
		}
	}
	return out, err
}

// Keeper holds the last read that worked.
type Keeper[T any] struct {
	mu    sync.Mutex
	last  T
	have  bool
	stale bool
}

// Read runs f (retrying an interrupted dump). On success the answer is kept and returned. On
// failure the last good answer is returned with stale true and the failure is logged; with no
// good answer yet, the zero value and false are returned, which the caller treats as "unknown"
// at its start (nothing was running on the strength of an earlier read).
func (k *Keeper[T]) Read(what string, log *slog.Logger, f func() (T, error)) (out T, stale bool) {
	v, err := Retry(f)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err == nil {
		k.last, k.have, k.stale = v, true, false
		return v, false
	}
	if log == nil {
		log = slog.Default()
	}
	if k.have {
		log.Warn("read failed, keeping the last answer that worked", "what", what, "err", err)
		k.stale = true
		return k.last, true
	}
	log.Warn("read failed and there is no earlier answer", "what", what, "err", err)
	var zero T
	return zero, false
}

// Stale says the last Read failed and returned an older answer.
func (k *Keeper[T]) Stale() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.stale
}
