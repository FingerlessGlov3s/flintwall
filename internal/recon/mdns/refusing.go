package mdns

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// The relay refuses a packet when a table of names it keeps (the claims it has learned, or the names it
// has checked on a link) has no room for it, and counts that in the rule's claim-limit. An alarm is raised
// while the counter rises, as the firewall's limit sets have one (A-3620): it is held for refusingClear
// after the last rise, so it can be seen.

// refusingClear is how long the alarm stays after the counter last rose.
const refusingClear = 10 * time.Minute

type refusingState struct {
	last  uint64
	moved time.Time
	total uint64
}

type refusingWatch struct {
	mu  sync.Mutex
	m   map[string]*refusingState
	now func() time.Time // a test's clock
}

// look takes each rule's claim-limit counter now and gives an alert for each whose counter rose within
// refusingClear. names maps a rule's id to its name; a rule that is not there is let go.
func (w *refusingWatch) look(names map[string]string, counts map[string]uint64) []recon.Alert {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	if w.m == nil {
		w.m = map[string]*refusingState{}
	}
	for id := range w.m {
		if _, ok := names[id]; !ok {
			delete(w.m, id)
		}
	}
	ids := make([]string, 0, len(names))
	for id := range names {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []recon.Alert
	for _, id := range ids {
		cur := counts[id]
		st, seen := w.m[id]
		if !seen {
			st = &refusingState{last: cur}
			w.m[id] = st
		}
		if cur > st.last {
			st.total += cur - st.last
			st.moved = now
		}
		st.last = cur // a counter that went down was rebuilt: it is the new start
		if st.moved.IsZero() || now.Sub(st.moved) > refusingClear {
			st.total = 0
			continue
		}
		out = append(out, recon.Alert{Kind: "mdns-relay-refusing:" + id, Detail: fmt.Sprintf("the mDNS relay rule %q has refused %d packets because the table of names it keeps for a link or a source has no room, the last at %s. A source that fills its share, or a link whose table is full, is refused until names expire. If it keeps happening, find the source in the rule's seen list", names[id], st.total, st.moved.UTC().Format(time.RFC3339))})
	}
	return out
}

// refusing reads the counters of the rules in force.
func (s *Subsystem) refusing() []recon.Alert {
	now := time.Now()
	if s.watch.now != nil {
		now = s.watch.now()
	}
	names, counts := map[string]string{}, map[string]uint64{}
	for _, r := range s.e.Rules() {
		names[r.ID] = r.Name
		if st, ok := s.e.Core().Stats(r.ID, now); ok {
			counts[r.ID] = st.Dropped[DropClaimLimit]
		}
	}
	return s.watch.look(names, counts)
}
