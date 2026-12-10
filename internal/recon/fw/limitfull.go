package fw

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

// A rule that drops or rejects keeps refusing the sources its full limit set has no room for (A-2975),
// so whoever fills the set denies the service to everyone else. The rule's limit-untracked counter is
// how many packets that was; the alarm is raised while it rises, and held for limitFullClear after the
// last rise so it can be seen (A-3160).

// limitFullClear is how long the alarm stays after the counter last rose.
const limitFullClear = 10 * time.Minute

type limitFullState struct {
	last  uint64
	moved time.Time
	total uint64
}

// limitWatch follows each refusing rule's counter between looks.
type limitWatch struct {
	mu  sync.Mutex
	m   map[string]*limitFullState
	now func() time.Time // a test's clock
	// shown is what the last look that could read the counters gave, for a look that can't.
	shown []recon.Alert
}

// look takes the counters now and gives the alerts: one for each rule whose counter rose within
// limitFullClear. refusing maps a rule's id to its name. A rule that is not listed any more is let go.
func (w *limitWatch) look(refusing map[string]string, counters map[string][2]uint64) []recon.Alert {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	if w.m == nil {
		w.m = map[string]*limitFullState{}
	}
	for id := range w.m {
		if _, ok := refusing[id]; !ok {
			delete(w.m, id)
		}
	}
	ids := make([]string, 0, len(refusing))
	for id := range refusing {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []recon.Alert
	for _, id := range ids {
		cur := counters[nft.RowCounter(id)+".limit-untracked"][0]
		st, seen := w.m[id]
		if !seen {
			st = &limitFullState{last: cur}
			w.m[id] = st
		}
		if cur > st.last {
			st.total += cur - st.last
			st.moved = now
		}
		st.last = cur // a counter that went down was rebuilt: it is the new start
		if st.moved.IsZero() || now.Sub(st.moved) > limitFullClear {
			st.total = 0
			continue
		}
		out = append(out, recon.Alert{Kind: "rule-limit-set-full:" + id, Detail: fmt.Sprintf("the limit set of firewall rule %q is full: %d new packets have been refused because their source or key has no room in it, the last at %s. The rule drops what its set has no room for, so one source filling the set refuses every other new source until entries expire. Find what fills the set (/firewall/rule status connection-limit-sources and dst-limit-sources), or set limit-when-full=accept on the rule to leave those sources unlimited", refusing[id], st.total, st.moved.UTC().Format(time.RFC3339))})
	}
	w.shown = out
	return out
}

// unreadable is what a pass that could not read the counters says: what was raised stays raised, held
// by its prefix so the engine marks it not read since instead of clearing it, and nothing new rises.
func (w *limitWatch) unreadable() []recon.Alert {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.shown) == 0 {
		return nil
	}
	out := slices.Clone(w.shown)
	out[0].Hold = []string{"rule-limit-set-full:"}
	return out
}

// limitFullAlerts reads the table's counters, only when a rule refuses.
func (s *Firewall) limitFullAlerts(ctx context.Context, refusing map[string]string) []recon.Alert {
	if len(refusing) == 0 {
		s.limitFull.look(nil, nil)
		return nil
	}
	counters, err := s.counterValues(ctx)
	if err != nil {
		return s.limitFull.unreadable() // the next pass reads again, and the last look's counts stand
	}
	return s.limitFull.look(refusing, counters)
}
