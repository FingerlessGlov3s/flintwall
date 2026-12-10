package commit

import (
	"fmt"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// A budget for the audit entries that an unauthenticated client can make: a refused web login
// and a refused API token. Each source is limited to an entry a minute already, but sources are cheap
// (every IPv6 /64 is one), and together they could roll the audit log over in a day. Past
// unauthAuditPerMinute entries in a minute, box-wide, the rest are counted, and one summary entry says
// how many, from how many sources, once the minute is over. What a refused login did to the
// lockout is unchanged: only the writing of the entry is limited.
const unauthAuditPerMinute = 120

// maxSummarySources bounds the set of sources a summary counts; past it they are counted, not named.
const maxSummarySources = 4096

type unauthBudget struct {
	mu      sync.Mutex
	started time.Time
	written int
	dropped int
	sources map[string]struct{}
	more    int // sources past maxSummarySources
}

// unauthAllow says whether an unauthenticated event's entry may be written now. It is called with the
// event's source, and counts the event when it may not. A window that has ended is summarised first.
func (e *Engine) unauthAllow(source string) bool {
	b := &e.unauth
	now := e.now()
	b.mu.Lock()
	sum, ok := b.roll(now)
	allowed := true
	if b.written >= unauthAuditPerMinute {
		allowed = false
		b.dropped++
		if _, have := b.sources[source]; !have {
			if len(b.sources) < maxSummarySources {
				if b.sources == nil {
					b.sources = map[string]struct{}{}
				}
				b.sources[source] = struct{}{}
			} else {
				b.more++
			}
		}
	} else {
		b.written++
	}
	b.mu.Unlock()
	if ok {
		e.mustAudit(sum)
	}
	return allowed
}

// flushUnauth writes the summary of a window that has ended, when no event has come to do it.
func (e *Engine) flushUnauth() {
	b := &e.unauth
	b.mu.Lock()
	sum, ok := b.roll(e.now())
	b.mu.Unlock()
	if ok {
		e.mustAudit(sum)
	}
}

// roll starts a new window when the last has ended, and returns the summary of one that dropped any.
// It holds b.mu.
func (b *unauthBudget) roll(now time.Time) (store.AuditEntry, bool) {
	if !b.started.IsZero() && now.Sub(b.started) < time.Minute && !now.Before(b.started) {
		return store.AuditEntry{}, false
	}
	var sum store.AuditEntry
	had := b.dropped > 0
	if had {
		sum = store.AuditEntry{Event: "login.refused-summary", User: "-", Via: "system", Result: "denied",
			Detail: fmt.Sprintf("%d refused logins and tokens from about %d sources in one minute were not recorded one by one: the first %d were",
				b.dropped, len(b.sources)+b.more, unauthAuditPerMinute)}
	}
	b.started, b.written, b.dropped, b.sources, b.more = now, 0, 0, nil, 0
	return sum, had
}
