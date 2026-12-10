package fw

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/nfgen"
)

// fullReadEvery is the oldest a read of the table is taken again for (A-4605): whatever the generation
// says, the table is read whole at least this often, so a change the generation does not show (none is
// known) is found within it.
const fullReadEvery = 5 * time.Minute

// actualMemo keeps the last full read of the table with what it was read under.
type actualMemo struct {
	mu  sync.Mutex
	key string
	at  time.Time
	a   *Actual
}

// get gives a copy of the last read when it was made under key and is under fullReadEvery old.
func (m *actualMemo) get(key string, now time.Time) *Actual {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.a == nil || m.key != key || now.Sub(m.at) >= fullReadEvery || now.Before(m.at) {
		return nil
	}
	c := *m.a
	c.Chains, c.Sets, c.Counters, c.Known = maps.Clone(m.a.Chains), maps.Clone(m.a.Sets), maps.Clone(m.a.Counters), maps.Clone(m.a.Known)
	c.Devices = slices.Clone(m.a.Devices)
	return &c
}

func (m *actualMemo) put(key string, a *Actual, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *a
	c.Chains, c.Sets, c.Counters, c.Known = maps.Clone(a.Chains), maps.Clone(a.Sets), maps.Clone(a.Counters), maps.Clone(a.Known)
	c.Devices = slices.Clone(a.Devices)
	m.key, m.at, m.a = key, now, &c
}

// forget drops the last read, so the next is a full one.
func (m *actualMemo) forget() {
	m.mu.Lock()
	m.a = nil
	m.mu.Unlock()
}

// actualKey is what a read of the table depends on besides the table itself: the kernel's ruleset
// generation, the interfaces with their MTUs (a device that goes leaves a flowtable with no change of
// generation), whether a trace or a kill holds its own table, and which alias sets the core holds and
// how big (they decide which sets a read reads). No generation, no key: the table is read.
func (s *Firewall) actualKey() (string, bool) {
	gen, err := nfgen.Generation()
	if err != nil {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "gen=%d trace=%v reset=%v", gen, s.tracing.Load(), s.resetting.Load())
	s.mu.Lock()
	w := s.world
	known := make([]string, 0, len(s.known))
	for n, k := range s.known {
		known = append(known, fmt.Sprintf("%s:%d", n, len(k)))
	}
	s.mu.Unlock()
	ifs := make([]string, 0, len(w.MTU))
	for n, mtu := range w.MTU {
		ifs = append(ifs, fmt.Sprintf("%s:%d", n, mtu))
	}
	slices.Sort(ifs)
	slices.Sort(known)
	b.WriteString(" ifs=" + strings.Join(ifs, ","))
	b.WriteString(" known=" + strings.Join(known, ","))
	return b.String(), true
}
